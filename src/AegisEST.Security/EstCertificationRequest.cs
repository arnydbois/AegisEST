//===============================================================================================================
// Name        : EstCertificationRequest.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads a certificate request.
// Description : Strict reader of PKCS #10 (RFC 2986), which also checks the signature. Anything that the
//               authority could read in another way is refused.
//===============================================================================================================

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Security;

/// <summary>Reason why a request could not be read.</summary>
public enum RequestReadError
{
    /// <summary>The request was read.</summary>
    None,

    /// <summary>The structure is not a valid, unambiguous PKCS #10 request.</summary>
    Malformed,

    /// <summary>The signature does not prove possession of the private key, or cannot be verified.</summary>
    InvalidSignature,
}

/// <summary>
/// A PKCS #10 request whose signature has been verified. Being readable does not make a request acceptable:
/// <see cref="RequestPolicy"/> decides that.
/// </summary>
/// <remarks>
/// AegisEST and the authority each parse the request. Anything they could read differently, such as a repeated
/// attribute or extension, is therefore refused here instead of being interpreted.
/// </remarks>
public sealed class EstCertificationRequest
{
    private EstCertificationRequest(byte[] der) => Der = der;

    /// <summary>The request, unchanged. This is what the authority receives.</summary>
    public byte[] Der { get; }

    /// <summary>Requested subject, DER encoded.</summary>
    public byte[] Subject { get; private set; } = [];

    /// <summary>Public key, as a DER encoded SubjectPublicKeyInfo.</summary>
    public byte[] PublicKeyInfo { get; private set; } = [];

    /// <summary>Public key algorithm.</summary>
    public string KeyAlgorithm { get; private set; } = "";

    /// <summary>Named curve, or <see langword="null"/> if the key does not use one.</summary>
    public string? Curve { get; private set; }

    /// <summary>Signature algorithm of the request.</summary>
    public string SignatureAlgorithm { get; private set; } = "";

    /// <summary>Attribute types present in the request.</summary>
    public IReadOnlyList<string> Attributes { get; private set; } = [];

    /// <summary>Requested extensions.</summary>
    public IReadOnlyList<X509Extension> Extensions { get; private set; } = [];

    /// <summary>Subject alternative names, each as a DER encoded GeneralName, in the order of the request.</summary>
    public IReadOnlyList<byte[]> AlternativeNames { get; private set; } = [];

    /// <summary>Channel binding value, if any. It must not be logged.</summary>
    public string? ChallengePassword { get; private set; }

    /// <summary>Reads a request and verifies its signature.</summary>
    public static bool TryRead(
        ReadOnlySpan<byte> der,
        [NotNullWhen(true)] out EstCertificationRequest? request,
        out RequestReadError error)
    {
        request = null;
        error = RequestReadError.Malformed;
        var candidate = new EstCertificationRequest(der.ToArray());
        try
        {
            // Read here first, strictly. .NET is more tolerant, and only checks the signature afterwards.
            candidate.Parse();
        }
        catch (Exception e) when (e is AsnContentException or CryptographicException)
        {
            return false;
        }

        error = RequestReadError.InvalidSignature;
        try
        {
            // Verifies the signature. The hash given here is for signing and is not used.
            CertificateRequest.LoadSigningRequest(
                candidate.Der,
                HashAlgorithmName.SHA384,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
                RSASignaturePadding.Pkcs1);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
        {
            return false;
        }

        error = RequestReadError.None;
        request = candidate;
        return true;
    }

    /// <summary>Refuses the request as malformed if a condition is not met.</summary>
    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new AsnContentException();
        }
    }

    /// <summary>Reads the structure (RFC 2986, section 4). Nothing may follow it, at any level.</summary>
    private void Parse()
    {
        var reader = new AsnReader(Der, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var info = outer.ReadSequence();
        SignatureAlgorithm = outer.ReadSequence().ReadObjectIdentifier();
        outer.ReadBitString(out _);
        outer.ThrowIfNotEmpty();

        // The version 1 of the standard is written as 0, and there is no other one.
        Require(info.TryReadInt32(out var version) && version == 0);
        Subject = info.ReadEncodedValue().ToArray();
        SubjectName.Read(Subject);
        PublicKeyInfo = info.ReadEncodedValue().ToArray();
        ParsePublicKey();

        // The attributes are mandatory in the standard, but some clients leave out an empty set.
        if (info.HasData)
        {
            var attributes = info.ReadSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
            info.ThrowIfNotEmpty();
            ParseAttributes(attributes);
        }
    }

    /// <summary>Reads the algorithm, the curve and the form of the public key.</summary>
    private void ParsePublicKey()
    {
        var reader = new AsnReader(PublicKeyInfo, AsnEncodingRules.DER);
        var key = reader.ReadSequence();
        var algorithm = key.ReadSequence();
        KeyAlgorithm = algorithm.ReadObjectIdentifier();
        if (algorithm.HasData && algorithm.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier))
        {
            Curve = algorithm.ReadObjectIdentifier();
            algorithm.ThrowIfNotEmpty();
        }

        var point = key.ReadBitString(out var unused);
        key.ThrowIfNotEmpty();

        // Keys are recognized by the hash of their encoding. A point can also be compressed, or be written with unused
        // bits, which would give the same key a second hash. So only the usual form is accepted.
        Require(unused == 0);
        Require(KeyAlgorithm != Oids.EcPublicKey || point is [4, ..]);
    }

    /// <summary>Reads the attributes. Each type can appear only once.</summary>
    private void ParseAttributes(AsnReader attributes)
    {
        var types = new List<string>();
        while (attributes.HasData)
        {
            var attribute = attributes.ReadSequence();
            var type = attribute.ReadObjectIdentifier();
            var values = attribute.ReadSetOf();
            attribute.ThrowIfNotEmpty();
            Require(!types.Contains(type));
            types.Add(type);

            if (type == Oids.ExtensionRequest)
            {
                ParseExtensions(values.ReadSequence());
                values.ThrowIfNotEmpty();
            }
            else if (type == Oids.ChallengePassword)
            {
                ChallengePassword = SubjectName.ReadText(values)
                    ?? throw new AsnContentException();
                values.ThrowIfNotEmpty();
            }
        }

        Attributes = types;
    }

    /// <summary>Reads the requested extensions. Each one can appear only once.</summary>
    private void ParseExtensions(AsnReader extensions)
    {
        var list = new List<X509Extension>();
        while (extensions.HasData)
        {
            var extension = extensions.ReadSequence();
            var oid = extension.ReadObjectIdentifier();
            var critical = extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();
            var value = extension.ReadOctetString();
            extension.ThrowIfNotEmpty();
            Require(list.TrueForAll(e => e.Oid!.Value != oid));
            list.Add(new X509Extension(oid, value, critical));
            if (oid == Oids.SubjectAlternativeName)
            {
                AlternativeNames = SubjectName.ReadAlternativeNames(value);
            }
        }

        Extensions = list;
    }
}

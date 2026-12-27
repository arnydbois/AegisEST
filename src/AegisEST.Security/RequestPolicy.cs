//===============================================================================================================
// Name        : RequestPolicy.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Technical rules for a certificate request.
// Description : - Curve, signature, attributes, extensions and usages that are accepted. Everything that is not
//                 in a list is refused.
//               - For a renewal, the names must be those of the current certificate.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Security;

/// <summary>Reason why a request does not follow a profile. Codes are stable: texts are translated elsewhere.</summary>
public enum RequestViolation
{
    /// <summary>Key algorithm or curve not accepted.</summary>
    KeyNotAccepted,

    /// <summary>Signature algorithm not accepted.</summary>
    SignatureNotAccepted,

    /// <summary>The request asks to change the subject.</summary>
    SubjectChangeRequested,

    /// <summary>Attribute not accepted.</summary>
    AttributeNotAccepted,

    /// <summary>Extension not accepted.</summary>
    ExtensionNotAccepted,

    /// <summary>The request asks for a CA certificate.</summary>
    AuthorityRequested,

    /// <summary>Extended key usage not accepted.</summary>
    ExtendedKeyUsageNotAccepted,

    /// <summary>The subject differs from that of the current certificate.</summary>
    SubjectMismatch,

    /// <summary>The alternative names differ from those of the current certificate.</summary>
    AlternativeNameMismatch,
}

/// <summary>A violation and the object identifier concerned, if any.</summary>
/// <param name="Violation">Reason.</param>
/// <param name="Oid">Object identifier found in the request.</param>
public sealed record RequestFinding(RequestViolation Violation, string? Oid = null);

/// <summary>
/// Technical rules applied to a request. The default values follow the project policy: ECDSA P-384 keys, and a
/// request signed with SHA-256 or SHA-384.
/// </summary>
public sealed record RequestPolicy
{
    // An authority may obey attributes and extensions that AegisEST does not know, for example to choose a template
    // or to map the certificate to a directory account. Lists of accepted types are therefore used, never lists of
    // refused ones.
    private static readonly string[] AcceptedAttributes = [Oids.ExtensionRequest, Oids.ChallengePassword];

    private static readonly string[] AcceptedExtensions =
    [
        Oids.SubjectAlternativeName, Oids.KeyUsage, Oids.ExtendedKeyUsage,
        Oids.BasicConstraints, Oids.SubjectKeyIdentifier,
    ];

    /// <summary>Accepted elliptic curves.</summary>
    public IReadOnlyList<string> Curves { get; init; } = [Oids.Secp384r1];

    /// <summary>Accepted signature algorithms of the request.</summary>
    public IReadOnlyList<string> SignatureAlgorithms { get; init; } = [Oids.EcdsaWithSha384, Oids.EcdsaWithSha256];

    /// <summary>Extended key usages a request may mention.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } =
        [Oids.ServerAuthentication, Oids.ClientAuthentication];

    /// <summary>Checks a request. An empty list means that it follows the policy.</summary>
    /// <remarks>This does not check that the names belong to the device: the inventory does.</remarks>
    public IReadOnlyList<RequestFinding> Check(EstCertificationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var findings = new List<RequestFinding>();
        if (request.KeyAlgorithm != Oids.EcPublicKey || request.Curve is null || !Curves.Contains(request.Curve))
        {
            findings.Add(new(RequestViolation.KeyNotAccepted, request.Curve ?? request.KeyAlgorithm));
        }

        if (!SignatureAlgorithms.Contains(request.SignatureAlgorithm))
        {
            findings.Add(new(RequestViolation.SignatureNotAccepted, request.SignatureAlgorithm));
        }

        foreach (var attribute in request.Attributes.Except(AcceptedAttributes))
        {
            findings.Add(new(
                attribute == Oids.ChangeSubjectName
                    ? RequestViolation.SubjectChangeRequested
                    : RequestViolation.AttributeNotAccepted,
                attribute));
        }

        foreach (var extension in request.Extensions)
        {
            CheckExtension(extension, findings);
        }

        return findings;
    }

    /// <summary>
    /// Checks that a renewal request has the same subject and alternative names as the current certificate
    /// (RFC 7030 section 4.2.2).
    /// </summary>
    public static IReadOnlyList<RequestFinding> CheckRenewal(
        EstCertificationRequest request, X509Certificate2 current)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(current);
        var findings = new List<RequestFinding>();
        if (!SubjectName.AreEqual(request.Subject, current.SubjectName.RawData))
        {
            findings.Add(new(RequestViolation.SubjectMismatch));
        }

        var extension = current.Extensions.FirstOrDefault(e => e.Oid?.Value == Oids.SubjectAlternativeName);
        var names = extension is null ? [] : SubjectName.ReadAlternativeNames(extension.RawData);
        if (!SubjectName.AreEqual(request.AlternativeNames, names))
        {
            findings.Add(new(RequestViolation.AlternativeNameMismatch));
        }

        return findings;
    }

    /// <summary>Checks one requested extension: its type, and its content for those that give rights.</summary>
    private void CheckExtension(X509Extension extension, List<RequestFinding> findings)
    {
        var oid = extension.Oid!.Value!;
        if (!AcceptedExtensions.Contains(oid))
        {
            findings.Add(new(RequestViolation.ExtensionNotAccepted, oid));
            return;
        }

        try
        {
            if (oid == Oids.BasicConstraints
                && new X509BasicConstraintsExtension(extension, extension.Critical).CertificateAuthority)
            {
                findings.Add(new(RequestViolation.AuthorityRequested, oid));
            }
            else if (oid == Oids.ExtendedKeyUsage)
            {
                var usages = new X509EnhancedKeyUsageExtension(extension, extension.Critical).EnhancedKeyUsages;
                findings.AddRange(usages.Cast<Oid>().Select(u => u.Value!).Except(ExtendedKeyUsages)
                    .Select(u => new RequestFinding(RequestViolation.ExtendedKeyUsageNotAccepted, u)));
            }
        }
        catch (CryptographicException)
        {
            findings.Add(new(RequestViolation.ExtensionNotAccepted, oid));
        }
    }
}

//===============================================================================================================
// Name        : Requests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Builds certificate requests for the tests.
// Description : Valid ones with .NET, and unusual ones by hand. The keys are created while the tests run.
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Tests.Security;

/// <summary>Builds requests while the tests run. No key is ever stored.</summary>
internal static class Requests
{
    public const string Subject = "CN=sw-lab-01.example.com, O=Example";

    /// <summary>Creates a valid request. Each parameter changes one thing.</summary>
    public static byte[] Create(
        string subject = Subject,
        string? dns = "sw-lab-01.example.com",
        ECCurve? curve = null,
        HashAlgorithmName? hash = null,
        AsymmetricAlgorithm? key = null,
        IEnumerable<X509Extension>? extensions = null,
        IEnumerable<AsnEncodedData>? attributes = null)
    {
        var name = new X500DistinguishedName(subject);
        var algorithm = hash ?? HashAlgorithmName.SHA384;
        using var generated = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP384);
        var request = key is RSA rsa
            ? new CertificateRequest(name, rsa, algorithm, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(name, (ECDsa?)key ?? generated, algorithm);
        if (dns is not null)
        {
            var builder = new SubjectAlternativeNameBuilder();
            builder.AddDnsName(dns);
            request.CertificateExtensions.Add(builder.Build());
        }

        foreach (var extension in extensions ?? [])
        {
            request.CertificateExtensions.Add(extension);
        }

        foreach (var attribute in attributes ?? [])
        {
            request.OtherRequestAttributes.Add(attribute);
        }

        return request.CreateSigningRequest();
    }

    /// <summary>Reads a request that must be accepted.</summary>
    public static EstCertificationRequest Read(byte[] der)
    {
        Assert.True(EstCertificationRequest.TryRead(der, out var request, out var error), error.ToString());
        return request;
    }

    /// <summary>Writes an attribute that contains a text.</summary>
    public static AsnEncodedData TextAttribute(string oid, string value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        return new AsnEncodedData(oid, writer.Encode());
    }

    /// <summary>Signs a hand-made CertificationRequestInfo, to test structures that .NET does not produce.</summary>
    public static byte[] CreateRaw(Action<AsnWriter> writeAttributes, int version = 0, bool sha1 = false, bool compressed = false,
        bool unusedBit = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        while (unusedBit && (key.ExportParameters(false).Q.Y![^1] & 1) != 0)
        {
            // Only a bit that is zero can be declared as unused.
            key.GenerateKey(ECCurve.NamedCurves.nistP384);
        }

        var info = new AsnWriter(AsnEncodingRules.DER);
        using (info.PushSequence())
        {
            info.WriteInteger(version);
            info.WriteEncodedValue(new X500DistinguishedName(Subject).RawData);
            info.WriteEncodedValue(compressed ? CompressedKey(key)
                : unusedBit ? KeyWithUnusedBit(key) : key.ExportSubjectPublicKeyInfo());
            using (info.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                writeAttributes(info);
            }
        }

        var encoded = info.Encode();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(encoded);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(sha1 ? "1.2.840.10045.4.1" : Oids.EcdsaWithSha384);
            }

            var hash = sha1 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA384;
            writer.WriteBitString(key.SignData(encoded, hash, DSASignatureFormat.Rfc3279DerSequence));
        }

        return writer.Encode();
    }

    /// <summary>Writes the same key, but declares that the last bit of the point does not count.</summary>
    private static byte[] KeyWithUnusedBit(ECDsa key)
    {
        var encoded = key.ExportSubjectPublicKeyInfo();
        var start = encoded.Length - 98;
        Assert.Equal((0, 4), (encoded[start], encoded[start + 1]));
        encoded[start] = 1;
        return encoded;
    }

    /// <summary>Writes a key in the compressed form, which the program refuses: X, and only the parity of Y.</summary>
    private static byte[] CompressedKey(ECDsa key)
    {
        var point = key.ExportParameters(false).Q;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Oids.EcPublicKey);
                writer.WriteObjectIdentifier(Oids.Secp384r1);
            }

            writer.WriteBitString([(byte)(2 + (point.Y![^1] & 1)), .. point.X!]);
        }

        return writer.Encode();
    }

    /// <summary>Writes an extension request attribute that contains DNS names, one extension for each.</summary>
    public static void WriteNames(AsnWriter writer, params string[] names)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(Oids.ExtensionRequest);
            using (writer.PushSetOf())
            using (writer.PushSequence())
            {
                foreach (var name in names)
                {
                    var builder = new SubjectAlternativeNameBuilder();
                    builder.AddDnsName(name);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(Oids.SubjectAlternativeName);
                        writer.WriteOctetString(builder.Build().RawData);
                    }
                }
            }
        }
    }
}

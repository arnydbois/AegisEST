//===============================================================================================================
// Name        : SignedStructure.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks the signature of a certificate or a CRL.
// Description : Reads the structure that both share, and accepts SHA-256, SHA-384 and SHA-512 with RSA or ECDSA.
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Revocation;

/// <summary>Structure shared by certificates and CRLs: a content, an algorithm and a signature.</summary>
internal sealed record SignedStructure(ReadOnlyMemory<byte> Content, string Algorithm, byte[] Signature)
{
    /// <exception cref="AsnContentException">The data is not valid.</exception>
    public static SignedStructure Read(byte[] der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        reader.ThrowIfNotEmpty();

        // The content is kept exactly as it was received, because the signature covers these bytes.
        var content = outer.ReadEncodedValue();
        var algorithm = ReadAlgorithm(outer);
        var signature = outer.ReadBitString(out var unused);
        outer.ThrowIfNotEmpty();
        return unused == 0 ? new(content, algorithm, signature) : throw new AsnContentException();
    }

    /// <exception cref="AsnContentException">The data is not valid.</exception>
    public static string ReadAlgorithm(AsnReader reader)
    {
        var algorithm = reader.ReadSequence();
        var oid = algorithm.ReadObjectIdentifier();
        if (FindHash(oid) is null)
        {
            // Unknown parameters, such as those of RSA-PSS. The algorithm is refused later.
            return oid;
        }

        if (algorithm.HasData)
        {
            // Absent for ECDSA, null for RSA.
            algorithm.ReadNull();
        }

        algorithm.ThrowIfNotEmpty();
        return oid;
    }

    /// <summary>Hash of an accepted signature algorithm. SHA-1 and unknown algorithms are never accepted.</summary>
    public static HashAlgorithmName? FindHash(string algorithm) => algorithm switch
    {
        Oids.EcdsaWithSha256 or Oids.RsaWithSha256 => HashAlgorithmName.SHA256,
        Oids.EcdsaWithSha384 or Oids.RsaWithSha384 => HashAlgorithmName.SHA384,
        Oids.EcdsaWithSha512 or Oids.RsaWithSha512 => HashAlgorithmName.SHA512,
        _ => null,
    };

    /// <summary>Checks the signature.</summary>
    public bool IsSignedBy(X509Certificate2 authority)
    {
        if (FindHash(Algorithm) is not { } known)
        {
            return false;
        }

        try
        {
            if (Algorithm is Oids.RsaWithSha256 or Oids.RsaWithSha384 or Oids.RsaWithSha512)
            {
                using var rsa = authority.GetRSAPublicKey();
                return rsa?.VerifyData(Content.Span, Signature, known, RSASignaturePadding.Pkcs1) ?? false;
            }

            using var ecdsa = authority.GetECDsaPublicKey();
            return ecdsa?.VerifyData(Content.Span, Signature, known, DSASignatureFormat.Rfc3279DerSequence) ?? false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

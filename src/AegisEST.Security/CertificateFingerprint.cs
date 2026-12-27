//===============================================================================================================
// Name        : CertificateFingerprint.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Recognizes a certificate by its fingerprint.
// Description : SHA-256, or SHA-1 where a standard still asks for it. The comparison takes a constant time.
//===============================================================================================================

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Security;

/// <summary>Hash that designates one certificate.</summary>
public sealed class CertificateFingerprint
{
    private readonly byte[] _hash;

    /// <summary>Only <see cref="Parse"/> creates one, so its length is always that of a supported algorithm.</summary>
    private CertificateFingerprint(byte[] hash) => _hash = hash;

    /// <summary>Algorithm of the hash: SHA-256 or SHA-1.</summary>
    public HashAlgorithmName Algorithm =>
        _hash.Length == SHA256.HashSizeInBytes ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;

    /// <summary>Reads a fingerprint, such as <c>sha-256:0A:1B:…</c>.</summary>
    /// <exception cref="InvalidDataException">The text is not a fingerprint.</exception>
    public static CertificateFingerprint Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Split(':', 2) is [var algorithm, var digits])
        {
            var hash = new byte[algorithm.ToUpperInvariant() switch
            {
                "SHA-256" => SHA256.HashSizeInBytes,
                "SHA-1" => SHA1.HashSizeInBytes,
                _ => 0,
            }];
            if (hash.Length > 0 && Convert.FromHexString(
                digits.Replace(":", "", StringComparison.Ordinal), hash, out _, out var written) == OperationStatus.Done
                && written == hash.Length)
            {
                return new(hash);
            }
        }

        throw new InvalidDataException($"{text} is not a SHA-1 or SHA-256 fingerprint, such as sha-256:0A:1B:…");
    }

    /// <summary>Tells whether this is the fingerprint of a certificate.</summary>
    public bool Matches(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return CryptographicOperations.FixedTimeEquals(_hash, certificate.GetCertHash(Algorithm));
    }
}

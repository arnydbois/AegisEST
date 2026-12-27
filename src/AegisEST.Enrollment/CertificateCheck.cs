//===============================================================================================================
// Name        : CertificateCheck.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks a certificate before it is delivered or accepted.
// Description : - Compares what the authority issued with what was approved: key, names, signature, usages,
//                 validity and issuer.
//               - Builds the chain with the authorities of the profile only, never with those of the system.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Inventory;
using AegisEST.Security;

namespace AegisEST.Enrollment;

/// <summary>Checks certificates against a profile.</summary>
internal static class CertificateCheck
{
    /// <summary>
    /// Compares an issued certificate with the approved request. Returns the first difference, or
    /// <see langword="null"/> if the certificate may be delivered.
    /// </summary>
    public static string? FindDifference(
        X509Certificate2 certificate, EstCertificationRequest request, CertificateProfile profile, DateTimeOffset now)
    {
        // The authority signed something. It is delivered only if it is what was approved: the same key and names, a
        // strong signature, no more rights than the profile gives, and a chain that ends at an accepted root.
        if (!certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(request.PublicKeyInfo))
        {
            return "public key";
        }

        if (RequestPolicy.CheckRenewal(request, certificate) is [var name, ..])
        {
            return name.Violation == RequestViolation.SubjectMismatch ? "subject" : "alternative names";
        }

        if (certificate.SignatureAlgorithm.Value is not (Oids.EcdsaWithSha384 or Oids.RsaWithSha384))
        {
            return "signature algorithm";
        }

        if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
        {
            return "authority certificate";
        }

        var usages = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(e => e.EnhancedKeyUsages.Cast<Oid>()).Select(u => u.Value!);
        if (!usages.ToHashSet().SetEquals(profile.ExtendedKeyUsages))
        {
            return "extended key usage";
        }

        var start = new DateTimeOffset(certificate.NotBefore);
        var end = new DateTimeOffset(certificate.NotAfter);
        if (end <= now || end - start > profile.MaximumValidity)
        {
            return "validity period";
        }

        // A start that is only a little late raises an alert and does not make the issuer wrong.
        return IsTrusted(certificate, profile, start > now ? start : now) ? null : "issuer";
    }

    /// <summary>Tells whether a certificate leads to an authority of the profile and is valid at a date.</summary>
    /// <remarks>The trust store of the machine is never used, and nothing is downloaded.</remarks>
    public static bool IsTrusted(X509Certificate2 certificate, CertificateProfile profile, DateTimeOffset at)
    {
        var authorities = new X509Certificate2Collection();
        using var chain = new X509Chain();
        try
        {
            // Only a root is trusted. An intermediate helps to build the chain, but does not end it.
            foreach (var der in profile.Authorities)
            {
                var authority = X509CertificateLoader.LoadCertificate(der);
                authorities.Add(authority);
                var isRoot = authority.SubjectName.RawData.AsSpan().SequenceEqual(authority.IssuerName.RawData);
                (isRoot ? chain.ChainPolicy.CustomTrustStore : chain.ChainPolicy.ExtraStore).Add(authority);
            }

            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // Checked with the last verified CRL.
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationTime = at.UtcDateTime;
            return chain.Build(certificate);
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }

            foreach (var authority in authorities)
            {
                authority.Dispose();
            }
        }
    }
}

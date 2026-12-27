using System.Collections.Immutable;
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Enrollment;

namespace AegisEST.Revocation;

/// <summary>A CRL that was verified.</summary>
/// <param name="Authority">Name of the authority that signed it.</param>
/// <param name="ThisUpdate">Date on which the authority made it.</param>
/// <param name="NextUpdate">End of its validity.</param>
public sealed record VerifiedCrl(string Authority, DateTimeOffset ThisUpdate, DateTimeOffset NextUpdate);

/// <summary>Keeps the last verified CRL of each authority, and looks certificates up in them.</summary>
/// <param name="clock">Clock.</param>
public sealed class RevocationLists(TimeProvider clock) : IRevocationStatus
{
    /// <summary>Difference accepted between the clocks of the authority and of this server.</summary>
    private static readonly TimeSpan ClockDifference = TimeSpan.FromMinutes(2);

    private readonly Lock _lock = new();
    private volatile ImmutableList<Entry> _entries = [];

    /// <summary>Takes a CRL if it can be trusted, in place of the previous one from the same authority.</summary>
    /// <param name="der">CRL.</param>
    /// <param name="authorities">Certificates of the accepted authorities.</param>
    /// <returns>The reason why the CRL is refused, or <see langword="null"/>.</returns>
    public string? Update(byte[] der, IEnumerable<byte[]> authorities) => Update(der, authorities, out _);

    /// <summary>Takes a CRL if it can be trusted, in place of the previous one from the same authority.</summary>
    /// <param name="der">CRL.</param>
    /// <param name="authorities">Certificates of the accepted authorities.</param>
    /// <param name="verified">What the CRL is, if it is accepted.</param>
    /// <returns>The reason why the CRL is refused, or <see langword="null"/>.</returns>
    public string? Update(byte[] der, IEnumerable<byte[]> authorities, out VerifiedCrl? verified)
    {
        verified = null;
        ArgumentNullException.ThrowIfNull(der);
        ArgumentNullException.ThrowIfNull(authorities);
        CertificateRevocationList list;
        try
        {
            list = CertificateRevocationList.Read(der);
        }
        catch (InvalidDataException e)
        {
            return e.Message;
        }

        var now = clock.GetUtcNow();
        if (list.ThisUpdate > now + ClockDifference)
        {
            return "Its date is in the future. Check the clocks.";
        }

        if (list.NextUpdate <= now)
        {
            return "It has expired.";
        }

        if (FindAuthority(list, authorities) is not { } authority)
        {
            return "It is not signed by an accepted authority.";
        }

        lock (_lock)
        {
            // An authority that has a new key signs a new list, and keeps the old one for its old certificates.
            var previous = _entries.Find(e => e.Authority.PublicKey.ExportSubjectPublicKeyInfo().AsSpan()
                    .SequenceEqual(authority.PublicKey.ExportSubjectPublicKeyInfo())
                && (e.List.Locations ?? []).SequenceEqual(list.Locations ?? []));
            if (previous is not null && previous.List.NextUpdate > now && previous.List.Number > list.Number)
            {
                authority.Dispose();
                return "It is older than the last verified one.";
            }

            _entries = (previous is null ? _entries : _entries.Remove(previous)).Add(new(authority, list));
        }

        verified = new(
            authority.SubjectName.Decode(X500DistinguishedNameFlags.None), list.ThisUpdate, list.NextUpdate);

        return null;
    }

    /// <inheritdoc/>
    public RevocationAnswer Check(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        SignedStructure signed;
        try
        {
            signed = SignedStructure.Read(certificate.RawData);
        }
        catch (AsnContentException)
        {
            return RevocationAnswer.Unknown;
        }

        // Only the key that signed the certificate says something about it: two keys of one authority share its name.
        var now = clock.GetUtcNow();
        var lists = _entries
            .Where(e => e.List.NextUpdate > now
                && e.List.Issuer.Span.SequenceEqual(certificate.IssuerName.RawData)
                && signed.IsSignedBy(e.Authority))
            .Select(e => e.List)
            .Where(l => l.Locations is null || l.Locations.Intersect(DistributionPoints.Read(certificate)).Any())
            .ToList();
        return lists.Count == 0 ? RevocationAnswer.Unknown
            : lists.Any(l => l.Contains(certificate.SerialNumberBytes.Span)) ? RevocationAnswer.Revoked
            : RevocationAnswer.Good;
    }

    private static X509Certificate2? FindAuthority(CertificateRevocationList list, IEnumerable<byte[]> authorities)
    {
        foreach (var der in authorities)
        {
            var authority = X509CertificateLoader.LoadCertificate(der);
            if (list.Issuer.Span.SequenceEqual(authority.SubjectName.RawData)
                && authority.Extensions.OfType<X509KeyUsageExtension>().All(u => u.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
                && list.Signed.IsSignedBy(authority))
            {
                return authority;
            }

            authority.Dispose();
        }

        return null;
    }

    private sealed record Entry(X509Certificate2 Authority, CertificateRevocationList List);
}

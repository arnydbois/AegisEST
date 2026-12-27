//===============================================================================================================
// Name        : RevocationLists.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tells whether a certificate is revoked.
// Description : - Accepts a CRL only if it is current, signed by an accepted authority, and not older than the
//                 last one.
//               - Looks up the certificates in memory. Without a CRL that covers it, a certificate is "unknown".
//===============================================================================================================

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

    // Replaced as a whole: a renewal reads the lists without waiting for an update.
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
    public string? Update(byte[] der, IEnumerable<byte[]> authorities, out VerifiedCrl? verified) =>
        Update(der, authorities, delta: false, out verified);

    /// <summary>
    /// Takes a delta CRL if it can be trusted and if the last verified complete CRL can be completed by it.
    /// </summary>
    /// <param name="der">Delta CRL.</param>
    /// <param name="authorities">Certificates of the accepted authorities.</param>
    /// <param name="verified">What the CRL is, if it is accepted.</param>
    /// <returns>The reason why the CRL is refused, or <see langword="null"/>.</returns>
    public string? UpdateDelta(byte[] der, IEnumerable<byte[]> authorities, out VerifiedCrl? verified) =>
        Update(der, authorities, delta: true, out verified);

    /// <summary>Verifies a CRL of either kind, then takes it.</summary>
    private string? Update(byte[] der, IEnumerable<byte[]> authorities, bool delta, out VerifiedCrl? verified)
    {
        verified = null;
        ArgumentNullException.ThrowIfNull(der);
        ArgumentNullException.ThrowIfNull(authorities);
        CertificateRevocationList list;
        try
        {
            list = CertificateRevocationList.Read(der, delta);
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

        // The dates and the signature protect together: an attacker could otherwise give an old list, from before a
        // revocation.
        if (FindAuthority(list, authorities) is not { } authority)
        {
            return "It is not signed by an accepted authority.";
        }

        lock (_lock)
        {
            // An authority that has a new key signs a new list, and keeps the old one for its old certificates.
            var entry = new Entry(authority, list);
            if (delta && FindGap(entry, _entries.Find(e => !e.IsDelta && e.Covers(entry)), now) is { } gap)
            {
                authority.Dispose();
                return gap;
            }

            var previous = _entries.Find(e => e.IsDelta == delta && e.Covers(entry));
            if (previous is not null && previous.List.NextUpdate > now && previous.List.Number > list.Number)
            {
                authority.Dispose();
                return "It is older than the last verified one.";
            }

            _entries = (previous is null ? _entries : _entries.Remove(previous)).Add(entry);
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
        var entries = _entries;
        var lists = entries
            .Where(e => !e.IsDelta && e.List.NextUpdate > now
                && e.List.Issuer.Span.SequenceEqual(certificate.IssuerName.RawData)
                && signed.IsSignedBy(e.Authority))
            .Where(e => e.List.Locations is null
                || e.List.Locations.Intersect(DistributionPoints.Read(certificate)).Any())
            .ToList();

        // One list that contains the certificate is enough. "Good" needs at least one list that covers it.
        return lists.Count == 0 ? RevocationAnswer.Unknown
            : lists.Any(e => IsRevoked(e, entries, certificate.SerialNumberBytes.Span, now)) ? RevocationAnswer.Revoked
            : RevocationAnswer.Good;
    }

    /// <summary>Looks a certificate up in a complete CRL and in the delta CRL that completes it, if there is one.</summary>
    private static bool IsRevoked(
        Entry complete, ImmutableList<Entry> entries, ReadOnlySpan<byte> serial, DateTimeOffset now)
    {
        // A delta CRL that is not newer than the complete one says nothing more (RFC 5280, section 5.2.4).
        var delta = entries.Find(e => e.IsDelta && e.Covers(complete)
            && e.List.Number > complete.List.Number)?.List;
        if (delta is null)
        {
            return complete.List.Contains(serial);
        }

        // What it revoked stays true after it has expired. Otherwise, preventing AegisEST from reading the next one
        // would make a revoked certificate good again. The end of a hold is only trusted as long as the list is valid.
        return delta.Contains(serial)
            || (complete.List.Contains(serial) && !(delta.NextUpdate > now && delta.Removes(serial)));
    }

    /// <summary>
    /// Tells why a delta CRL cannot complete the last verified CRL: some revocations could be in neither list.
    /// </summary>
    private static string? FindGap(Entry delta, Entry? complete, DateTimeOffset now) =>
        complete is null || complete.List.NextUpdate <= now
            ? "The complete CRL that it completes was not read."
            : complete.List.Number < delta.List.BaseNumber
                ? $"It needs the complete CRL number {delta.List.BaseNumber}, or a later one. The last one read is "
                    + $"number {complete.List.Number}."
                : null;

    /// <summary>
    /// Finds the accepted authority that signed a CRL. It must have the right to sign one (RFC 5280, section 4.2.1.3).
    /// </summary>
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

    /// <summary>A verified CRL, with the certificate whose key signed it.</summary>
    private sealed record Entry(X509Certificate2 Authority, CertificateRevocationList List)
    {
        private readonly byte[] _key = Authority.PublicKey.ExportSubjectPublicKeyInfo();

        /// <summary>Whether it only holds the changes since a complete CRL.</summary>
        public bool IsDelta => List.BaseNumber is not null;

        /// <summary>Tells whether another CRL, complete or not, is about the same certificates.</summary>
        public bool Covers(Entry other) => _key.AsSpan().SequenceEqual(other._key)
            && (List.Locations ?? []).SequenceEqual(other.List.Locations ?? []);
    }
}

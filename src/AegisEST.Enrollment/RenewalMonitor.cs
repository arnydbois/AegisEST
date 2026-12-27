//===============================================================================================================
// Name        : RenewalMonitor.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Finds the renewals that did not take place.
// Description : Uses the dates of the certificates only, because a device that has given up sends nothing.
//===============================================================================================================

using AegisEST.Inventory;

namespace AegisEST.Enrollment;

/// <summary>Finds the certificates that should have been renewed.</summary>
/// <remarks>
/// A device may try once while the service is stopped, then never again. AegisEST sees no failed attempt in that
/// case, so the search relies on dates only.
/// </remarks>
public static class RenewalMonitor
{
    /// <summary>Part of the validity period after which a renewal is late.</summary>
    public const double LateAfter = 0.8;

    /// <summary>
    /// Returns the current certificates that are late, the closest to expiry first. Expired ones are included.
    /// </summary>
    public static IReadOnlyList<CertificateRecord> FindLate(
        IEnumerable<CertificateRecord> certificates, DateTimeOffset now) =>
        [.. certificates
            .Where(c => c.State == CertificateState.Active
                && now >= c.NotBefore + ((c.NotAfter - c.NotBefore) * LateAfter))
            .OrderBy(c => c.NotAfter)];
}

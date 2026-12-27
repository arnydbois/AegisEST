//===============================================================================================================
// Name        : UnknownCertificate.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Certificate that AegisEST should know but does not.
// Description : Found in the records of the authority: either issued on the request of the gateway without an
//               approval, or with a template of AegisEST for another account.
//===============================================================================================================

namespace AegisEST.Inventory;

/// <summary>Why a certificate should have been known.</summary>
public enum UnknownCertificateKind
{
    /// <summary>
    /// It was requested as if by the gateway, but AegisEST did not approve it. The gateway may be compromised.
    /// </summary>
    NotApproved,

    /// <summary>It was issued with a template of AegisEST, on the request of another account.</summary>
    IssuedElsewhere,
}

/// <summary>A certificate found in the records of the authority, that AegisEST should know but does not.</summary>
/// <param name="SerialNumber">Serial number, in hexadecimal.</param>
/// <param name="Kind">Why it should have been known.</param>
/// <param name="Request">Number of the request at the authority.</param>
/// <param name="Requester">Account that sent the request.</param>
/// <param name="NotAfter">End of validity.</param>
/// <param name="FoundAt">Date on which it was found.</param>
public sealed record UnknownCertificate(
    string SerialNumber, UnknownCertificateKind Kind, string Request, string Requester, DateTimeOffset NotAfter,
    DateTimeOffset FoundAt)
{
    /// <summary>Common name.</summary>
    public string? CommonName { get; init; }

    /// <summary>Whether the authority has revoked it since.</summary>
    public bool Revoked { get; init; }

    /// <summary>
    /// Tells whether a serial number is that of this certificate. Not every program writes the first zeros and the
    /// letters in the same way.
    /// </summary>
    public bool HasSerialNumber(string serialNumber)
    {
        ArgumentNullException.ThrowIfNull(serialNumber);
        return SerialNumber.TrimStart('0').Equals(serialNumber.TrimStart('0'), StringComparison.OrdinalIgnoreCase);
    }
}

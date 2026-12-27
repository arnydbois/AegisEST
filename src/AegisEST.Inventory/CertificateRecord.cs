//===============================================================================================================
// Name        : CertificateRecord.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Certificate of the inventory, with its state.
// Description : Follows a certificate from its delivery to its replacement or its revocation, and remembers
//               which device owns each key.
//===============================================================================================================

namespace AegisEST.Inventory;

/// <summary>Stored state of a certificate. Expiry is computed from the dates.</summary>
public enum CertificateState
{
    /// <summary>Current certificate of the device for its profile.</summary>
    Active,

    /// <summary>A newer certificate exists. This one stays valid: the device may not have installed the new one.</summary>
    Replaced,

    /// <summary>Revocation requested. Already refused by AegisEST.</summary>
    Revoking,

    /// <summary>Revocation confirmed by the authority.</summary>
    Revoked,

    /// <summary>Issued by the authority, but not delivered. It must be revoked.</summary>
    Withheld,

    /// <summary>
    /// Issued without AegisEST, then linked to the device by an operator. A ban revokes it, but it never proves who the
    /// device is.
    /// </summary>
    Linked,
}

/// <summary>A certificate known to the inventory.</summary>
/// <param name="Thumbprint">SHA-256 hash of the certificate, in hexadecimal.</param>
/// <param name="Der">Certificate, DER encoded.</param>
/// <param name="DeviceId">Device it belongs to.</param>
/// <param name="Profile">Name of its profile. Empty if it was issued without AegisEST.</param>
/// <param name="PublicKeyHash">SHA-256 hash of its public key, in hexadecimal.</param>
/// <param name="NotBefore">Start of validity.</param>
/// <param name="NotAfter">End of validity.</param>
/// <param name="State">State.</param>
public sealed record CertificateRecord(
    string Thumbprint,
    byte[] Der,
    Guid DeviceId,
    string Profile,
    string PublicKeyHash,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    CertificateState State)
{
    /// <summary>Date on which the authority confirmed the revocation.</summary>
    public DateTimeOffset? RevokedAt { get; init; }

    /// <summary>Date on which the certificate was first seen in a verified CRL.</summary>
    public DateTimeOffset? PublishedAt { get; init; }

    /// <summary>Number of times that the revocation was asked for.</summary>
    public int RevocationAttempts { get; init; }

    /// <summary>Date of the last attempt.</summary>
    public DateTimeOffset? RevocationAttemptedAt { get; init; }

    /// <summary>Reason of the last failure.</summary>
    public string? RevocationError { get; init; }
}

/// <summary>A key that has been certified. It belongs to one device only.</summary>
/// <param name="PublicKeyHash">SHA-256 hash of the public key, in hexadecimal.</param>
/// <param name="DeviceId">Device it belongs to.</param>
/// <param name="FirstCertifiedAt">Date of its first certificate.</param>
public sealed record DeviceKey(string PublicKeyHash, Guid DeviceId, DateTimeOffset FirstCertifiedAt);

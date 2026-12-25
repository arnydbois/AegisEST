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
}

/// <summary>A certificate known to the inventory.</summary>
/// <param name="Thumbprint">SHA-256 hash of the certificate, in hexadecimal.</param>
/// <param name="Der">Certificate, DER encoded.</param>
/// <param name="DeviceId">Device it belongs to.</param>
/// <param name="Profile">Name of its profile.</param>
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
    CertificateState State);

/// <summary>A key that has been certified. It belongs to one device only.</summary>
/// <param name="PublicKeyHash">SHA-256 hash of the public key, in hexadecimal.</param>
/// <param name="DeviceId">Device it belongs to.</param>
/// <param name="FirstCertifiedAt">Date of its first certificate.</param>
public sealed record DeviceKey(string PublicKeyHash, Guid DeviceId, DateTimeOffset FirstCertifiedAt);

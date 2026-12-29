//===============================================================================================================
// Name        : CertificateProfile.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Rules for a kind of certificate.
// Description : Template of the authority, accepted authorities, usages, longest validity, reuse of the key, and
//               channel binding.
//===============================================================================================================

using AegisEST.Security;

namespace AegisEST.Inventory;

/// <summary>Rule for a key that has already been certified.</summary>
public enum KeyReuse
{
    /// <summary>Each certificate needs a new key.</summary>
    Forbidden,

    /// <summary>The device may keep its key until the key reaches a maximum age.</summary>
    AllowedUntilAge,
}

/// <summary>Kind of certificate that a label delivers.</summary>
/// <param name="Name">Unique name.</param>
/// <param name="AuthorityProfile">Name of the profile at the authority, such as an AD CS template.</param>
public sealed record CertificateProfile(string Name, string AuthorityProfile)
{
    /// <summary>Technical rules applied to requests.</summary>
    public RequestPolicy RequestPolicy { get; init; } = new();

    /// <summary>Certificates of the accepted authorities, DER encoded, up to and including the root.</summary>
    public IReadOnlyList<byte[]> Authorities { get; init; } = [];

    /// <summary>Extended key usages that an issued certificate must have, no more and no less.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } =
        [Oids.ServerAuthentication, Oids.ClientAuthentication];

    /// <summary>Longest validity accepted for an issued certificate.</summary>
    public TimeSpan MaximumValidity { get; init; } = TimeSpan.FromDays(732);

    /// <summary>Rule for a key that has already been certified.</summary>
    public KeyReuse KeyReuse { get; init; } = KeyReuse.Forbidden;

    /// <summary>Maximum age of a key when reuse is allowed, counted from its first certificate.</summary>
    public TimeSpan MaximumKeyAge { get; init; } = TimeSpan.FromDays(1461);

    /// <summary>Whether requests must carry a verified channel binding value.</summary>
    public bool ChannelBindingRequired { get; init; }

    /// <summary>
    /// Domains to which the names of the devices must belong, or an empty list for no limit. An operator chooses the
    /// names of the devices: without a limit, one of them could be that of another server.
    /// </summary>
    public IReadOnlyList<string> DnsDomains { get; init; } = [];
}

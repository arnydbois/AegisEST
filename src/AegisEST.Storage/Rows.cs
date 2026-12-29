//===============================================================================================================
// Name        : Rows.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Rows of the tables of the database.
// Description : One class for each table, used by Entity Framework Core inside this module only. A change here
//               needs a migration.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Protocol;

namespace AegisEST.Storage;

// One class for each table. The business modules never see them.
/// <summary>Label of an EST address, and the profile that it selects.</summary>
internal sealed class LabelRow
{
    /// <summary>Label, or an empty text for the default one.</summary>
    public required string Label { get; init; }

    public required string Profile { get; set; }
}

/// <summary>Profile. Its rules are always read together, so they need no column of their own.</summary>
internal sealed class ProfileRow
{
    public required string Name { get; init; }

    /// <summary>Whole profile, in JSON.</summary>
    public required string Definition { get; set; }
}

/// <summary>Device and its state.</summary>
internal sealed class DeviceRow
{
    public required Guid Id { get; init; }

    public required string Name { get; set; }

    /// <summary>Name in upper case. SQLite only ignores the case of ASCII letters.</summary>
    public required string NormalizedName { get; set; }

    public required DeviceState State { get; set; }

    public required bool EnrollmentRequired { get; set; }

    public required string? StateReason { get; set; }
}

/// <summary>What a device may request with a profile.</summary>
internal sealed class DeviceProfileRow
{
    public required Guid DeviceId { get; init; }

    public required string Profile { get; init; }

    public required IReadOnlyList<byte[]> Subjects { get; set; }

    public required IReadOnlyList<byte[]> AlternativeNames { get; set; }

    public required bool RenewalAllowed { get; set; }
}

/// <summary>Enrollment code. Only its hash is stored.</summary>
internal sealed class CodeRow
{
    public required Guid Id { get; init; }

    public required Guid DeviceId { get; init; }

    public required string Profile { get; init; }

    public required byte[] Hash { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    public required EnrollmentCodeState State { get; set; }

    public required string? PublicKeyHash { get; set; }
}

/// <summary>Enrollment or renewal that was approved, from its request to its result.</summary>
internal sealed class EnrollmentRow
{
    public required Guid Id { get; init; }

    public required Guid DeviceId { get; init; }

    public required string Profile { get; init; }

    public required EstOperation Operation { get; init; }

    public required string PublicKeyHash { get; init; }

    public required byte[] Request { get; init; }

    public required DateTimeOffset StartedAt { get; init; }

    public required EnrollmentState State { get; set; }

    public required Guid? CodeId { get; set; }

    public required string? AuthorityRequest { get; set; }

    public required string? CertificateThumbprint { get; set; }

    public required DateTimeOffset? CompletedAt { get; set; }

    public required string? Detail { get; set; }
}

/// <summary>Certificate of the inventory, with the progress of its revocation.</summary>
internal sealed class CertificateRow
{
    public required string Thumbprint { get; init; }

    public required byte[] Der { get; init; }

    /// <summary>SHA-256 hash of the issuer name.</summary>
    public required string IssuerHash { get; init; }

    public required string SerialNumber { get; init; }

    public required Guid DeviceId { get; init; }

    public required string Profile { get; init; }

    public required string PublicKeyHash { get; init; }

    public required DateTimeOffset NotBefore { get; init; }

    public required DateTimeOffset NotAfter { get; init; }

    public required CertificateState State { get; set; }

    public required DateTimeOffset? RevokedAt { get; set; }

    public required DateTimeOffset? PublishedAt { get; set; }

    public required int RevocationAttempts { get; set; }

    public required DateTimeOffset? RevocationAttemptedAt { get; set; }

    public required string? RevocationError { get; set; }
}

/// <summary>Key that has been certified, and the only device that may use it.</summary>
internal sealed class KeyRow
{
    public required string PublicKeyHash { get; init; }

    public required Guid DeviceId { get; init; }

    public required DateTimeOffset FirstCertifiedAt { get; init; }
}

/// <summary>Alert for the operators.</summary>
internal sealed class AlertRow
{
    public long Id { get; init; }

    public required EnrollmentAlertKind Kind { get; init; }

    public required Guid EnrollmentId { get; init; }

    public required DateTimeOffset At { get; init; }

    public required string? Detail { get; init; }
}

/// <summary>The only row exists while the issuance is stopped.</summary>
internal sealed class IssuanceStopRow
{
    public const int OnlyId = 1;

    public int Id { get; init; } = OnlyId;

    public required string Reason { get; init; }

    public required string? Author { get; init; }

    public required DateTimeOffset At { get; init; }

    public required RestoreState Restore { get; init; }
}

/// <summary>Last event of the audit log that a syslog server received.</summary>
internal sealed class SentPositionRow
{
    public required string Server { get; init; }

    public required long Sequence { get; init; }

    public required string Hash { get; init; }

    public required DateTimeOffset At { get; init; }
}

/// <summary>Event of the audit log, linked to the previous one by its hash.</summary>
internal sealed class AuditRow
{
    public required long Sequence { get; init; }

    public required DateTimeOffset At { get; init; }

    public required AuditAuthorKind AuthorKind { get; init; }

    public required string? AuthorName { get; init; }

    public required AuditAction Action { get; init; }

    public required AuditResult Result { get; init; }

    public required string? Source { get; init; }

    public required string? Device { get; init; }

    public required string? Profile { get; init; }

    public required string? SerialNumber { get; init; }

    public required Guid? OperationId { get; init; }

    public required string? Detail { get; init; }

    public required string PreviousHash { get; init; }

    public required string Hash { get; init; }
}

/// <summary>Certificate found at the authority that AegisEST should have known.</summary>
internal sealed class UnknownCertificateRow
{
    public required string SerialNumber { get; init; }

    public required UnknownCertificateKind Kind { get; init; }

    public required string Request { get; init; }

    public required string Requester { get; init; }

    public required string? CommonName { get; init; }

    public required DateTimeOffset NotAfter { get; init; }

    public required DateTimeOffset FoundAt { get; init; }

    public required bool Revoked { get; set; }
}

/// <summary>A setting changed from the web interface, which replaces that of the configuration file.</summary>
internal sealed class SettingRow
{
    public required string Name { get; init; }

    /// <summary>JSON, because each setting has its own content.</summary>
    public required string Value { get; init; }
}

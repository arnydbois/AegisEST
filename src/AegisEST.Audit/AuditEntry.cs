//===============================================================================================================
// Name        : AuditEntry.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Content of an event of the audit log.
// Description : Who did what, when, from where, on which device, and with which result. An event never contains
//               a code, a password or a private key.
//===============================================================================================================

namespace AegisEST.Audit;

/// <summary>Who caused an event.</summary>
public enum AuditAuthorKind
{
    /// <summary>A person, by the account that ran the command.</summary>
    Operator,

    /// <summary>An EST client.</summary>
    Device,

    /// <summary>AegisEST, by itself.</summary>
    Service,
}

/// <summary>What happened.</summary>
public enum AuditAction
{
    /// <summary>A profile was added or changed.</summary>
    ProfileSaved,

    /// <summary>A label now selects another profile.</summary>
    LabelSaved,

    /// <summary>A label no longer selects any profile.</summary>
    LabelRemoved,

    /// <summary>A device was added.</summary>
    DeviceAdded,

    /// <summary>What a device may request was added or changed.</summary>
    AuthorizationSaved,

    /// <summary>A device may no longer use a profile.</summary>
    AuthorizationRemoved,

    /// <summary>A code was created. The code itself is never recorded.</summary>
    EnrollmentOpened,

    /// <summary>A device was banned.</summary>
    DeviceBanned,

    /// <summary>A ban was lifted.</summary>
    DeviceReinstated,

    /// <summary>A device was disabled.</summary>
    DeviceDisabled,

    /// <summary>A disabled device was accepted again.</summary>
    DeviceEnabled,

    /// <summary>A client asked for a certificate: AegisEST accepted or refused.</summary>
    CertificateRequested,

    /// <summary>The authority answered an accepted request.</summary>
    CertificateIssued,

    /// <summary>The authority was asked to revoke a certificate.</summary>
    CertificateRevoked,

    /// <summary>A revoked certificate was seen in a verified CRL.</summary>
    RevocationPublished,

    /// <summary>The authority issued a certificate as if for AegisEST, which did not approve it.</summary>
    UnknownCertificateFound,

    /// <summary>An operator linked such a certificate, or one issued to another account, to a device.</summary>
    CertificateLinked,

    /// <summary>The issuance of certificates was stopped for every device.</summary>
    IssuanceStopped,

    /// <summary>The issuance of certificates was resumed.</summary>
    IssuanceResumed,

    /// <summary>The database comes from a backup: what happened since that backup is not in it.</summary>
    DatabaseRestored,

    /// <summary>The oldest events were removed at the end of the retention period.</summary>
    AuditLogShortened,

    /// <summary>An administrator restarted a program of AegisEST.</summary>
    ServiceRestarted,

    /// <summary>An administrator downloaded a copy of the database.</summary>
    DatabaseBackedUp,

    /// <summary>An administrator changed a setting of AegisEST.</summary>
    SettingsChanged,
}

/// <summary>How it ended.</summary>
public enum AuditResult
{
    /// <summary>Done.</summary>
    Success,

    /// <summary>Refused by a rule, of AegisEST or of the authority.</summary>
    Refused,

    /// <summary>Not done because of an error.</summary>
    Failed,

    /// <summary>The result is not known yet.</summary>
    Pending,
}

/// <summary>Author of an event.</summary>
/// <param name="Kind">Kind of author.</param>
/// <param name="Name">Account or device, or <see langword="null"/> for a client that did not prove who it is.</param>
public sealed record AuditAuthor(AuditAuthorKind Kind, string? Name = null)
{
    /// <summary>Address from which an operator used the API.</summary>
    public string? Address { get; init; }
}

/// <summary>An event to record. It must never contain a code, a password or a private key.</summary>
/// <param name="At">Date.</param>
/// <param name="Author">Author.</param>
/// <param name="Action">What happened.</param>
/// <param name="Result">How it ended.</param>
public sealed record AuditEntry(DateTimeOffset At, AuditAuthor Author, AuditAction Action, AuditResult Result)
{
    /// <summary>Address of the client.</summary>
    public string? Source { get; init; } = Author.Address;

    /// <summary>Name of the device concerned. A client that failed to authenticate only claimed it.</summary>
    public string? Device { get; init; }

    /// <summary>Name of the profile concerned.</summary>
    public string? Profile { get; init; }

    /// <summary>Serial number of the certificate concerned.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>Identifier shared by a request and its result.</summary>
    public Guid? OperationId { get; init; }

    /// <summary>Reason or description.</summary>
    public string? Detail { get; init; }
}

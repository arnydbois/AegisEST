//===============================================================================================================
// Name        : ApiTypes.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Answers and requests of the API, seen from the browser.
// Description : Same content as Contracts.cs in AegisEST.API. The interface is a client like any other, and does
//               not share its code.
//===============================================================================================================

using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace AegisEST.Web;

// Answers of the API, described in docs/api/openapi.json. States are texts, because the API may add new ones.

/// <summary>Why the API refused something.</summary>
public sealed record Problem(string? Code, string? Title);

/// <summary>Whether the API knows the person, and whether a Windows account can sign in.</summary>
public sealed record Session(Caller? Caller, bool WindowsAccounts);

/// <summary>Name and password typed in the page.</summary>
public sealed record SignInRequest(string Name, string Password)
{
    /// <summary>Hides the password if the request is ever written somewhere.</summary>
    public override string ToString() => $"SignInRequest {{ Name = {Name} }}";
}

/// <summary>Person who uses the interface, and what they may do.</summary>
public sealed record Caller(string Name, IReadOnlyList<string> Roles, bool Session)
{
    // The interface only hides what would be refused. The API is what checks the roles.
    public bool IsOperator => Roles.Contains("operator");

    public bool IsAdministrator => Roles.Contains("administrator");
}

/// <summary>A device in the list.</summary>
public sealed record DeviceItem(
    string Name, string State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    DateTimeOffset? FirstExpiry);

/// <summary>Part of the list of devices, and the number of devices that match.</summary>
public sealed record DevicePage(IReadOnlyList<DeviceItem> Devices, int Total);

/// <summary>A device, with its open enrollments and its certificates.</summary>
public sealed record DeviceView(
    string Name, string State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    IReadOnlyList<OpenEnrollment> OpenEnrollments, IReadOnlyList<CertificateView> Certificates);

/// <summary>A code that can still be used. Its text is never given again.</summary>
public sealed record OpenEnrollment(string Profile, DateTimeOffset ExpiresAt);

/// <summary>A certificate of a device, with the progress of its revocation.</summary>
public sealed record CertificateView(
    string SerialNumber, string Profile, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string State,
    DateTimeOffset? RevokedAt, DateTimeOffset? PublishedAt, int RevocationAttempts, string? RevocationError,
    string Subject, string Issuer, IReadOnlyList<string> Names, string Fingerprint, string Sha1Fingerprint, string Pem);

/// <summary>What a device may request with a profile.</summary>
public sealed record DeviceAuthorization(
    string Profile, IReadOnlyList<string> Subjects, IReadOnlyList<string> DnsNames, IReadOnlyList<string> IpAddresses,
    bool RenewalAllowed);

/// <summary>What a device may request, when the address already gives the profile.</summary>
public sealed record AuthorizationRequest(
    IReadOnlyList<string> Subjects, IReadOnlyList<string> DnsNames, IReadOnlyList<string> IpAddresses,
    bool RenewalAllowed);

/// <summary>A device to add.</summary>
public sealed record DeviceRequest(string Name, IReadOnlyList<DeviceAuthorization> Profiles);

/// <param name="Devices">Devices as written in the file: the API checks them.</param>
public sealed record DeviceImport(JsonElement Devices);

/// <summary>What an import did.</summary>
public sealed record DeviceImportResult(int Added, int Changed, int Unchanged);

/// <summary>A profile to create or replace.</summary>
public sealed record ProfileRequest(
    string AuthorityProfile, string Authorities, IReadOnlyList<string> Labels, bool Default,
    IReadOnlyList<string> ExtendedKeyUsages, int MaximumValidityDays, string KeyReuse, int MaximumKeyAgeDays,
    bool ChannelBindingRequired, IReadOnlyList<string> DnsDomains);

/// <summary>Enrollment to open.</summary>
public sealed record EnrollmentRequest(string Profile);

/// <summary>Name and code to write in the device. This is the only time the code is given.</summary>
public sealed record EnrollmentOpened(string UserName, string Code, DateTimeOffset ExpiresAt);

/// <summary>Ban of a device.</summary>
public sealed record BanRequest(string Reason);

/// <summary>Result of a ban.</summary>
public sealed record BanView(int CertificatesToRevoke);

/// <summary>A certificate that should have been renewed.</summary>
public sealed record LateRenewal(string Device, string Profile, DateTimeOffset NotAfter);

/// <summary>A certificate of the authority that AegisEST should know but does not.</summary>
public sealed record UnknownCertificate(
    string SerialNumber, string Kind, string Request, string Requester, string? CommonName, DateTimeOffset NotAfter,
    DateTimeOffset FoundAt);

/// <summary>Unknown certificate to link to a device.</summary>
public sealed record CertificateLinkRequest(string SerialNumber);

/// <summary>Whether certificates are issued.</summary>
public sealed record IssuanceView(
    bool Stopped, string? Reason, string? StoppedBy, DateTimeOffset? StoppedAt, string Restore);

/// <summary>Stop of the issuance.</summary>
public sealed record IssuanceStopRequest(string Reason);

/// <summary>What the control program knows of the authority.</summary>
public sealed record AuthorityStatus(
    IReadOnlyList<CrlStatus> Crls, bool CanRevoke, RecordsStatus? Records,
    IReadOnlyList<UnfinishedRevocation> Revocations)
{
    /// <summary>Whether a renewal that needs a CRL could be refused now.</summary>
    public bool RefusesRenewals => Crls.Count == 0 || Crls.Any(c => !c.Delta && c.State == "unavailable");

    /// <summary>Whether someone has to do something. A revocation that is only in progress is normal.</summary>
    public bool NeedsAttention =>
        RefusesRenewals || !CanRevoke || Crls.Any(c => c.State is "notRefreshed" or "unavailable") || Records?.Problem is not null
        || Revocations.Any(r => r.State != "revoked" && r.Error is not null);
}

/// <summary>State of a configured CRL.</summary>
public sealed record CrlStatus(
    string Address, bool Delta, string State, string? Authority, DateTimeOffset? VerifiedAt, DateTimeOffset? ThisUpdate,
    DateTimeOffset? NextUpdate, string? Problem);

/// <summary>Last comparison with the records of the authority.</summary>
public sealed record RecordsStatus(DateTimeOffset? ComparedAt, string? Problem);

/// <summary>A revocation that no CRL shows yet.</summary>
public sealed record UnfinishedRevocation(
    string Device, string Profile, string SerialNumber, string State, DateTimeOffset? RevokedAt, int Attempts,
    string? Error);

/// <summary>Part of the audit log, the most recent event first.</summary>
public sealed record AuditPage(IReadOnlyList<AuditEvent> Events);

/// <summary>An event of the audit log.</summary>
public sealed record AuditEvent(
    long Sequence, DateTimeOffset At, string AuthorKind, string? AuthorName, string Action, string Result,
    string? Source, string? Device, string? Profile, string? SerialNumber, string? Detail);

/// <summary>A profile, with its authorities both in PEM and described.</summary>
public sealed record ProfileView(
    string Name, string AuthorityProfile, string Authorities, IReadOnlyList<AuthorityView> AuthorityCertificates,
    IReadOnlyList<string> Labels, bool Default, IReadOnlyList<string> ExtendedKeyUsages, int MaximumValidityDays,
    string KeyReuse, int MaximumKeyAgeDays, bool ChannelBindingRequired, IReadOnlyList<string> DnsDomains);

public sealed record SettingsView(
    SettingView<CrlSettings> Crls, SettingView<SyslogSettings> Syslog, SettingView<RetentionSettings> Retention, FileSettings File);
public sealed record SettingView<T>(T Value, bool FromWeb, bool Pending);
public sealed record CrlSettings(IReadOnlyList<string> Complete, IReadOnlyList<string> Delta);
public sealed record SyslogSettings(string? Server, string? Authorities, string? Fingerprint);
public sealed record RetentionSettings(int? Days);
public sealed record FileSettings(
    string Database, string? Logs, string Listen, string? Authority, string? GatewayAccount, IReadOnlyList<AccessView> Access);
public sealed record AccessView(string Role, IReadOnlyList<string> Members);

/// <summary>Description of the certificate of an authority.</summary>
public sealed record AuditCheck(bool Intact, long First, long Last, string LastHash, IReadOnlyList<AuditSent> Sent);
public sealed record AuditSent(string Server, long Sequence, DateTimeOffset At);
public sealed record ServiceView(string Id, string Name, string State, bool CanRestart);
public sealed record AuthorityView(
    string Subject, string Fingerprint, string Sha1Fingerprint, DateTimeOffset NotAfter, bool IsRoot, string Pem);

/// <summary>Conversions prepared during the build: the published interface contains no unused code.</summary>
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(Problem))]
[JsonSerializable(typeof(Session))]
[JsonSerializable(typeof(SignInRequest))]
[JsonSerializable(typeof(Caller))]
[JsonSerializable(typeof(DevicePage))]
[JsonSerializable(typeof(DeviceView))]
[JsonSerializable(typeof(IReadOnlyList<DeviceAuthorization>))]
[JsonSerializable(typeof(AuthorizationRequest))]
[JsonSerializable(typeof(DeviceRequest))]
[JsonSerializable(typeof(DeviceImport))]
[JsonSerializable(typeof(DeviceImportResult))]
[JsonSerializable(typeof(ProfileRequest))]
[JsonSerializable(typeof(EnrollmentRequest))]
[JsonSerializable(typeof(EnrollmentOpened))]
[JsonSerializable(typeof(BanRequest))]
[JsonSerializable(typeof(BanView))]
[JsonSerializable(typeof(IReadOnlyList<LateRenewal>))]
[JsonSerializable(typeof(IReadOnlyList<UnknownCertificate>))]
[JsonSerializable(typeof(CertificateLinkRequest))]
[JsonSerializable(typeof(IssuanceView))]
[JsonSerializable(typeof(IssuanceStopRequest))]
[JsonSerializable(typeof(AuthorityStatus))]
[JsonSerializable(typeof(AuditPage))]
[JsonSerializable(typeof(IReadOnlyList<ProfileView>))]
[JsonSerializable(typeof(IReadOnlyList<ServiceView>))]
[JsonSerializable(typeof(AuditCheck))]
[JsonSerializable(typeof(SettingsView))]
internal sealed partial class ApiJson : JsonSerializerContext
{
    /// <summary>
    /// Finds the conversion of a type. A type that is missing from the list above fails at the first use.
    /// </summary>
    public static JsonTypeInfo<T> For<T>() => (JsonTypeInfo<T>)Default.GetTypeInfo(typeof(T))!;
}

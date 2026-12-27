using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace AegisEST.Web;

// Answers of the API, described in docs/api/openapi.json. States are texts, because the API may add new ones.

public sealed record Problem(string? Code, string? Title);

public sealed record Caller(string Name, IReadOnlyList<string> Roles)
{
    public bool IsOperator => Roles.Contains("operator");

    public bool IsAdministrator => Roles.Contains("administrator");
}

public sealed record DeviceItem(
    string Name, string State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    DateTimeOffset? FirstExpiry);

public sealed record DevicePage(IReadOnlyList<DeviceItem> Devices, int Total);

public sealed record DeviceView(
    string Name, string State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    IReadOnlyList<OpenEnrollment> OpenEnrollments, IReadOnlyList<CertificateView> Certificates);

public sealed record OpenEnrollment(string Profile, DateTimeOffset ExpiresAt);

public sealed record CertificateView(
    string SerialNumber, string Profile, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string State,
    DateTimeOffset? RevokedAt, DateTimeOffset? PublishedAt, int RevocationAttempts, string? RevocationError);

public sealed record DeviceAuthorization(
    string Profile, IReadOnlyList<string> Subjects, IReadOnlyList<string> DnsNames, IReadOnlyList<string> IpAddresses,
    bool RenewalAllowed);

public sealed record AuthorizationRequest(
    IReadOnlyList<string> Subjects, IReadOnlyList<string> DnsNames, IReadOnlyList<string> IpAddresses,
    bool RenewalAllowed);

public sealed record DeviceRequest(string Name, IReadOnlyList<DeviceAuthorization> Profiles);

/// <param name="Devices">Devices as written in the file: the API checks them.</param>
public sealed record DeviceImport(JsonElement Devices);

public sealed record DeviceImportResult(int Added, int Changed, int Unchanged);

public sealed record ProfileRequest(
    string AuthorityProfile, string Authorities, IReadOnlyList<string> Labels, bool Default,
    IReadOnlyList<string> ExtendedKeyUsages, int MaximumValidityDays, string KeyReuse, int MaximumKeyAgeDays,
    bool ChannelBindingRequired);

public sealed record EnrollmentRequest(string Profile);

public sealed record EnrollmentOpened(string UserName, string Code, DateTimeOffset ExpiresAt);

public sealed record BanRequest(string Reason);

public sealed record BanView(int CertificatesToRevoke);

public sealed record LateRenewal(string Device, string Profile, DateTimeOffset NotAfter);

public sealed record UnknownCertificate(
    string SerialNumber, string Kind, string Request, string Requester, string? CommonName, DateTimeOffset NotAfter,
    DateTimeOffset FoundAt);

public sealed record IssuanceView(bool Stopped, string? Reason, string? StoppedBy, DateTimeOffset? StoppedAt);

public sealed record IssuanceStopRequest(string Reason);

public sealed record AuthorityStatus(
    IReadOnlyList<CrlStatus> Crls, bool CanRevoke, RecordsStatus? Records,
    IReadOnlyList<UnfinishedRevocation> Revocations)
{
    /// <summary>Whether a renewal that needs a CRL could be refused now.</summary>
    public bool RefusesRenewals => Crls.Count == 0 || Crls.Any(c => c.State == "unavailable");

    /// <summary>Whether someone has to do something. A revocation that is only in progress is normal.</summary>
    public bool NeedsAttention =>
        RefusesRenewals || !CanRevoke || Crls.Any(c => c.State == "notRefreshed") || Records?.Problem is not null
        || Revocations.Any(r => r.State != "revoked" && r.Error is not null);
}

public sealed record CrlStatus(
    string Address, string State, string? Authority, DateTimeOffset? VerifiedAt, DateTimeOffset? ThisUpdate,
    DateTimeOffset? NextUpdate, string? Problem);

public sealed record RecordsStatus(DateTimeOffset? ComparedAt, string? Problem);

public sealed record UnfinishedRevocation(
    string Device, string Profile, string SerialNumber, string State, DateTimeOffset? RevokedAt, int Attempts,
    string? Error);

public sealed record AuditPage(IReadOnlyList<AuditEvent> Events);

public sealed record AuditEvent(
    long Sequence, DateTimeOffset At, string AuthorKind, string? AuthorName, string Action, string Result,
    string? Source, string? Device, string? Profile, string? SerialNumber, string? Detail);

public sealed record ProfileView(
    string Name, string AuthorityProfile, string Authorities, IReadOnlyList<AuthorityView> AuthorityCertificates,
    IReadOnlyList<string> Labels, bool Default, IReadOnlyList<string> ExtendedKeyUsages, int MaximumValidityDays,
    string KeyReuse, int MaximumKeyAgeDays, bool ChannelBindingRequired);

public sealed record AuthorityView(string Subject, string Fingerprint, DateTimeOffset NotAfter);

/// <summary>Conversions prepared during the build: the published interface contains no unused code.</summary>
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(Problem))]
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
[JsonSerializable(typeof(IssuanceView))]
[JsonSerializable(typeof(IssuanceStopRequest))]
[JsonSerializable(typeof(AuthorityStatus))]
[JsonSerializable(typeof(AuditPage))]
[JsonSerializable(typeof(IReadOnlyList<ProfileView>))]
internal sealed partial class ApiJson : JsonSerializerContext
{
    public static JsonTypeInfo<T> For<T>() => (JsonTypeInfo<T>)Default.GetTypeInfo(typeof(T))!;
}

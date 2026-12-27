using System.Collections.Immutable;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Tests.Unit;

/// <summary>A store whose whole content can be read and changed by a test.</summary>
internal interface ITestStore : IEnrollmentStore, IDisposable
{
    StoreData Current { get; }

    void Change(Func<StoreData, StoreData> change);
}

/// <summary>Content of a store.</summary>
internal sealed record StoreData
{
    public ImmutableDictionary<string, string> Labels { get; init; } = ImmutableDictionary<string, string>.Empty;

    public ImmutableDictionary<string, CertificateProfile> Profiles { get; init; } =
        ImmutableDictionary<string, CertificateProfile>.Empty;

    public ImmutableDictionary<Guid, Device> Devices { get; init; } = ImmutableDictionary<Guid, Device>.Empty;

    public ImmutableDictionary<(Guid, string), DeviceProfile> DeviceProfiles { get; init; } =
        ImmutableDictionary<(Guid, string), DeviceProfile>.Empty;

    public ImmutableDictionary<Guid, EnrollmentCode> Codes { get; init; } =
        ImmutableDictionary<Guid, EnrollmentCode>.Empty;

    public ImmutableDictionary<Guid, EnrollmentRecord> Enrollments { get; init; } =
        ImmutableDictionary<Guid, EnrollmentRecord>.Empty;

    public ImmutableDictionary<string, CertificateRecord> Certificates { get; init; } =
        ImmutableDictionary<string, CertificateRecord>.Empty;

    public ImmutableDictionary<string, DeviceKey> Keys { get; init; } =
        ImmutableDictionary<string, DeviceKey>.Empty;

    public ImmutableList<EnrollmentAlert> Alerts { get; init; } = [];

    public IssuanceStop? IssuanceStop { get; init; }

    public ImmutableList<AuditEntry> Events { get; init; } = [];
}

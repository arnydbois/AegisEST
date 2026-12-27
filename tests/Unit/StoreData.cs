//===============================================================================================================
// Name        : StoreData.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Content of a store for the tests.
// Description : Shared by the store in memory and by the real database, so that the same tests run on both.
//===============================================================================================================

using System.Collections.Immutable;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Tests.Unit;

/// <summary>A store whose whole content can be read and changed by a test.</summary>
internal interface ITestStore : IEnrollmentStore, IDisposable
{
    /// <summary>Content after the last transaction.</summary>
    StoreData Current { get; }

    /// <summary>Prepares a situation without going through the rules of the program.</summary>
    void Change(Func<StoreData, StoreData> change);
}

/// <summary>Content of a store.</summary>
internal sealed record StoreData
{
    // Each dictionary uses the key that the database uses.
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

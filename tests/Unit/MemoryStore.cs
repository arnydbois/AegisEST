//===============================================================================================================
// Name        : MemoryStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Store in memory for the tests.
// Description : Behaves like the database: one transaction at a time, and nothing written after an exception.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Tests.Unit;

/// <summary>Chooses the store of the shared tests: memory here, a real database in the integration tests.</summary>
internal static class TestStores
{
    public static ITestStore Create() => new MemoryStore();
}

/// <summary>Store in memory, with one transaction at a time and a rollback when the work throws.</summary>
internal sealed class MemoryStore : ITestStore
{
    // The whole content is one immutable value: a transaction that fails simply does not replace it.
    private readonly Lock _lock = new();

    public StoreData Current { get; private set; } = new();

    public Task<T> TransactAsync<T>(Func<IEnrollmentSession, T> work, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            var session = new Session(Current);
            var result = work(session);
            Current = session.Data;
            return Task.FromResult(result);
        }
    }

    public void Change(Func<StoreData, StoreData> change) => Current = change(Current);

    public void Dispose()
    {
    }

    /// <summary>Transaction, which works on its own copy of the content.</summary>
    private sealed class Session(StoreData data) : IEnrollmentSession
    {
        public StoreData Data { get; private set; } = data;

        public CertificateProfile? FindProfileByLabel(string? label) =>
            Data.Labels.TryGetValue(label ?? "", out var name) ? FindProfile(name) : null;

        public CertificateProfile? FindProfile(string name) => Data.Profiles.GetValueOrDefault(name);

        public Device? FindDevice(string name) =>
            Data.Devices.Values.SingleOrDefault(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

        public Device? FindDevice(Guid id) => Data.Devices.GetValueOrDefault(id);

        public DeviceProfile? FindDeviceProfile(Guid deviceId, string profile) =>
            Data.DeviceProfiles.GetValueOrDefault((deviceId, profile));

        public IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId, string profile) =>
            [.. Data.Codes.Values.Where(c => c.DeviceId == deviceId && c.Profile == profile)];

        public IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId) =>
            [.. Data.Codes.Values.Where(c => c.DeviceId == deviceId)];

        public EnrollmentRecord? FindEnrollment(Guid id) => Data.Enrollments.GetValueOrDefault(id);

        public IReadOnlyList<EnrollmentRecord> ListEnrollments(string publicKeyHash) =>
            [.. Data.Enrollments.Values.Where(e => e.PublicKeyHash == publicKeyHash)];

        public IReadOnlyList<EnrollmentRecord> ListEnrollments(Guid deviceId, string profile, DateTimeOffset after) =>
            [.. Data.Enrollments.Values.Where(
                e => e.DeviceId == deviceId && e.Profile == profile && e.StartedAt > after)];

        public CertificateRecord? FindCertificate(string thumbprint) => Data.Certificates.GetValueOrDefault(thumbprint);

        public IReadOnlyList<CertificateRecord> ListCertificates(Guid deviceId) =>
            [.. Data.Certificates.Values.Where(c => c.DeviceId == deviceId)];

        public DeviceKey? FindKey(string publicKeyHash) => Data.Keys.GetValueOrDefault(publicKeyHash);

        public void Save(Device device) =>
            Data = Data with { Devices = Data.Devices.SetItem(device.Id, device) };

        public void Save(EnrollmentCode code) =>
            Data = Data with { Codes = Data.Codes.SetItem(code.Id, code) };

        public void Save(EnrollmentRecord enrollment) =>
            Data = Data with { Enrollments = Data.Enrollments.SetItem(enrollment.Id, enrollment) };

        public void Save(CertificateRecord certificate) =>
            Data = Data with { Certificates = Data.Certificates.SetItem(certificate.Thumbprint, certificate) };

        public void Save(DeviceKey key) =>
            Data = Data with { Keys = Data.Keys.SetItem(key.PublicKeyHash, key) };

        public IssuanceStop? FindIssuanceStop() => Data.IssuanceStop;

        public void SaveIssuanceStop(IssuanceStop? value) => Data = Data with { IssuanceStop = value };

        public void Add(EnrollmentAlert alert) => Data = Data with { Alerts = Data.Alerts.Add(alert) };

        public void Record(AuditEntry entry) => Data = Data with { Events = Data.Events.Add(entry) };
    }
}

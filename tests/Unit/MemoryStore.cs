using System.Collections.Immutable;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Tests.Unit;

/// <summary>Store in memory, with one transaction at a time and a rollback when the work throws.</summary>
internal sealed class MemoryStore : IEnrollmentStore
{
    private readonly Lock _lock = new();

    public Data Current { get; private set; } = new();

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

    public void Change(Func<Data, Data> change) => Current = change(Current);

    internal sealed record Data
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
    }

    private sealed class Session(Data data) : IEnrollmentSession
    {
        public Data Data { get; private set; } = data;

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

        public void Add(EnrollmentAlert alert) => Data = Data with { Alerts = Data.Alerts.Add(alert) };
    }
}

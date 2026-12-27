//===============================================================================================================
// Name        : SqliteTestStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Real database for the shared tests.
// Description : Takes the place of MemoryStore, so that the same tests check the decisions on both stores.
//===============================================================================================================

using System.Collections.Immutable;
using AegisEST.Enrollment;
using AegisEST.Storage;

namespace AegisEST.Tests.Unit;

/// <summary>Gives a real database to the tests shared with the unit tests.</summary>
internal static class TestStores
{
    public static ITestStore Create() => new SqliteTestStore();
}

/// <summary>Real database in a temporary folder, deleted at the end of the test.</summary>
internal sealed class SqliteTestStore : ITestStore
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-");

    public SqliteTestStore() => Store = SqliteStore.Open(File, TimeProvider.System);

    public string File => Path.Combine(_folder.FullName, "test.db");

    public SqliteStore Store { get; }

    public StoreData Current => Run(Read);

    public Task<T> TransactAsync<T>(Func<IEnrollmentSession, T> work, CancellationToken cancellationToken) =>
        Store.TransactAsync(work, cancellationToken);

    /// <summary>
    /// Saves what a test changed. The codes and the enrollments only change through the program itself.
    /// </summary>
    public void Change(Func<StoreData, StoreData> change) => Run(session =>
    {
        var before = Read(session);
        var data = change(before);
        foreach (var profile in data.Profiles.Values)
        {
            session.Save(profile);
        }

        foreach (var (label, profile) in data.Labels)
        {
            session.SaveLabel(label, profile);
        }

        foreach (var device in data.Devices.Values)
        {
            session.Save(device);
        }

        foreach (var allowed in data.DeviceProfiles.Values)
        {
            session.Save(allowed);
        }

        foreach (var certificate in data.Certificates.Values)
        {
            session.Save(certificate);
        }

        return data;
    });

    /// <summary>Waits for its turn: a server may be using the database at the same time.</summary>
    public T Run<T>(Func<StorageSession, T> work) =>
        Store.ChangeAsync(work, CancellationToken.None).GetAwaiter().GetResult();

    public void Dispose()
    {
        Store.Dispose();
        _folder.Delete(recursive: true);
    }

    /// <summary>Reads the whole database.</summary>
    private static StoreData Read(StorageSession session)
    {
        var context = session.Context;
        return new()
        {
            Labels = context.Labels.ToImmutableDictionary(l => l.Label, l => l.Profile),
            Profiles = Names(context.Profiles.Select(p => p.Name))
                .ToImmutableDictionary(n => n, n => session.FindProfile(n)!),
            Devices = context.Devices.Select(d => d.Id).ToList()
                .ToImmutableDictionary(i => i, i => session.FindDevice(i)!),
            DeviceProfiles = context.DeviceProfiles.Select(a => new { a.DeviceId, a.Profile }).ToList()
                .ToImmutableDictionary(
                    a => (a.DeviceId, a.Profile), a => session.FindDeviceProfile(a.DeviceId, a.Profile)!),
            Codes = context.Codes.Select(c => new { c.DeviceId, c.Profile }).Distinct().ToList()
                .SelectMany(c => session.ListCodes(c.DeviceId, c.Profile)).ToImmutableDictionary(c => c.Id),
            Enrollments = context.Enrollments.Select(e => e.Id).ToList()
                .ToImmutableDictionary(i => i, i => session.FindEnrollment(i)!),
            Certificates = Names(context.Certificates.Select(c => c.Thumbprint))
                .ToImmutableDictionary(t => t, t => session.FindCertificate(t)!),
            Keys = Names(context.Keys.Select(k => k.PublicKeyHash))
                .ToImmutableDictionary(k => k, k => session.FindKey(k)!),
            IssuanceStop = session.FindIssuanceStop(),
            Alerts = [.. session.ListAlerts()],
            Events = [.. session.ListAuditEvents().Select(e => e.Entry)],
        };
    }

    private static List<string> Names(IQueryable<string> names) => [.. names];
}

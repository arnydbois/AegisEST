using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Storage;

namespace AegisEST.CLI;

/// <summary>Local commands. They open the database directly, so the right to read its file is the only control.</summary>
internal static class Commands
{
    private const string Usage = """
        Usage:
          aegisest import <database> <file>            Adds or updates profiles and devices.
          aegisest enroll <database> <device> <profile>  Opens enrollment and shows the code, once.
          aegisest disable <database> <device>         Refuses a device for a time.
          aegisest enable <database> <device>          Accepts a disabled device again.
          aegisest ban <database> <device> <reason>    Refuses a device and revokes its certificates.
          aegisest reinstate <database> <device>       Lifts a ban. The device must enroll again.
          aegisest status <database> <device>          Shows a device and its certificates.
          aegisest late <database>                     Lists the certificates that should have been renewed.
          aegisest backup <database> <file>            Copies the database.
        """;

    public static async Task<int> RunAsync(string[] arguments, TextWriter output, TextWriter error)
    {
        try
        {
            switch (arguments)
            {
                case ["import", var database, var file]:
                    await ImportAsync(database, file, output).ConfigureAwait(false);
                    return 0;
                case ["enroll", var database, var device, var profile]:
                    return await EnrollAsync(database, device, profile, output, error).ConfigureAwait(false);
                case ["disable", var database, var device]:
                    await ChangeAsync(database, device, DeviceLifecycle.Disable, output).ConfigureAwait(false);
                    return 0;
                case ["enable", var database, var device]:
                    await ChangeAsync(database, device, DeviceLifecycle.Enable, output).ConfigureAwait(false);
                    return 0;
                case ["ban", var database, var device, var reason] when !string.IsNullOrWhiteSpace(reason):
                    await BanAsync(database, device, reason, output).ConfigureAwait(false);
                    return 0;
                case ["reinstate", var database, var device]:
                    await ChangeAsync(database, device, DeviceLifecycle.Reinstate, output).ConfigureAwait(false);
                    return 0;
                case ["status", var database, var device]:
                    await ShowAsync(database, device, output).ConfigureAwait(false);
                    return 0;
                case ["late", var database]:
                    await ListLateAsync(database, output).ConfigureAwait(false);
                    return 0;
                case ["backup", var database, var file]:
                    using (var store = OpenExisting(database))
                    {
                        await store.BackupAsync(file, default).ConfigureAwait(false);
                    }

                    return 0;
                default:
                    await error.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 2;
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException
            or UnauthorizedAccessException or DbException)
        {
            await error.WriteLineAsync(e.Message).ConfigureAwait(false);
            return 1;
        }
    }

    private static SqliteStore OpenExisting(string database) => File.Exists(database)
        ? SqliteStore.Open(database, TimeProvider.System)
        : throw new FileNotFoundException($"{database} does not exist.");

    private static async Task ImportAsync(string database, string file, TextWriter output)
    {
        var inventory = ConfigurationFile.Read<InventoryFile>(file);
        var folder = Path.GetDirectoryName(Path.GetFullPath(file))!;
        using var store = SqliteStore.Open(database, TimeProvider.System);
        await store.ChangeAsync(session => inventory.Apply(session, folder), default).ConfigureAwait(false);
        await output.WriteLineAsync($"{inventory.Profiles.Count} profiles and {inventory.Devices.Count} devices saved.")
            .ConfigureAwait(false);
    }

    private static async Task<int> EnrollAsync(
        string database, string name, string profile, TextWriter output, TextWriter error)
    {
        using var store = OpenExisting(database);
        var device = await store.TransactAsync(s => s.FindDevice(name), default).ConfigureAwait(false);
        var service = new EnrollmentService(store, new Unused(), TimeProvider.System, new());
        var code = device is null
            ? null
            : await service.OpenEnrollmentAsync(device.Id, profile, default).ConfigureAwait(false);
        if (code is null)
        {
            await error.WriteLineAsync("This device does not exist, is not authorized, or does not have this profile.")
                .ConfigureAwait(false);
            return 1;
        }

        await output.WriteLineAsync($"User name: {device!.Name}").ConfigureAwait(false);
        await output.WriteLineAsync($"Code:      {code}").ConfigureAwait(false);
        await output.WriteLineAsync("Valid once, for 24 hours. It cannot be shown again.").ConfigureAwait(false);
        return 0;
    }

    private static Device Find(StorageSession session, string name) =>
        session.FindDevice(name) ?? throw new InvalidDataException($"The device {name} does not exist.");

    private static async Task ChangeAsync(
        string database, string name, Action<IEnrollmentSession, Guid> change, TextWriter output)
    {
        using var store = OpenExisting(database);
        var device = await store.ChangeAsync(
            session =>
            {
                change(session, Find(session, name).Id);
                return Find(session, name);
            },
            default).ConfigureAwait(false);
        await output.WriteLineAsync(Describe(device)).ConfigureAwait(false);
    }

    private static async Task BanAsync(string database, string name, string reason, TextWriter output)
    {
        using var store = OpenExisting(database);
        var count = await store.ChangeAsync(
            session => DeviceLifecycle.Ban(session, Find(session, name).Id, reason, TimeProvider.System.GetUtcNow()),
            default).ConfigureAwait(false);
        await output.WriteLineAsync($"""
            {name} is banned: AegisEST refuses it from now on.
            Certificates to revoke: {count}. The control program does it. Follow it with "aegisest status".
            This does not disconnect the device: its certificates may be accepted until each system reads the next CRL.
            Certificates obtained without AegisEST are not known here, and are not revoked.
            """).ConfigureAwait(false);
    }

    private static async Task ShowAsync(string database, string name, TextWriter output)
    {
        using var store = OpenExisting(database);
        var now = TimeProvider.System.GetUtcNow();
        var (device, certificates) = await store.ChangeAsync(
            session => (Find(session, name), session.ListCertificates(Find(session, name).Id)), default)
            .ConfigureAwait(false);
        await output.WriteLineAsync(Describe(device)).ConfigureAwait(false);
        foreach (var certificate in certificates.Where(c => c.NotAfter > now).OrderBy(c => c.NotBefore))
        {
            using var parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
            await output.WriteLineAsync(
                $"{certificate.Profile}\t{parsed.SerialNumber}\texpires {Format(certificate.NotAfter)}\t{Describe(certificate)}")
                .ConfigureAwait(false);
        }
    }

    private static string Describe(Device device) =>
        $"{device.Name}: {device.State}"
        + (device.StateReason is { } reason ? $" ({reason})" : "")
        + (device.EnrollmentRequired ? ", new enrollment required" : "");

    private static string Describe(CertificateRecord certificate) => certificate switch
    {
        { State: CertificateState.Active } => "active",
        { State: CertificateState.Replaced } => "replaced, still valid",
        { State: CertificateState.Revoked, PublishedAt: { } seen } => $"revoked, seen in the CRL {Format(seen)}",
        { State: CertificateState.Revoked } => "revoked, not seen in a CRL yet",
        { RevocationError: { } error } => $"NOT REVOKED, {certificate.RevocationAttempts} attempts: {error}",
        _ => "NOT REVOKED, waiting for the control program",
    };

    private static string Format(DateTimeOffset date) =>
        date.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    private static async Task ListLateAsync(string database, TextWriter output)
    {
        using var store = OpenExisting(database);
        var now = TimeProvider.System.GetUtcNow();
        var late = await store.ChangeAsync(
            session => RenewalMonitor.FindLate(session.ListActiveCertificates(), now)
                .Select(c => (session.FindDevice(c.DeviceId)!.Name, c.Profile, c.NotAfter)).ToList(),
            default).ConfigureAwait(false);
        foreach (var (name, profile, end) in late)
        {
            await output.WriteLineAsync($"{name}\t{profile}\t{(end <= now ? "expired" : "expires")} {Format(end)}")
                .ConfigureAwait(false);
        }
    }

    /// <summary>Opening enrollment never looks at a CRL.</summary>
    private sealed class Unused : IRevocationStatus
    {
        public RevocationAnswer Check(X509Certificate2 certificate) => RevocationAnswer.Unknown;
    }
}

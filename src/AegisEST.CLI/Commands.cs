//===============================================================================================================
// Name        : Commands.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Commands of the program "aegisest".
// Description : Imports, enrollments, bans, stop of the issuance, supervision, audit log and backup, directly on
//               the database. The access rights of its file are the only control, so the program is for the
//               administrators of the server.
//===============================================================================================================

using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Storage;

namespace AegisEST.CLI;

/// <summary>Local commands. They open the database directly, so the right to read its file is the only control.</summary>
internal static class Commands
{
    /// <summary>Events shown by "audit". The export gives them all.</summary>
    private const int ShownEvents = 50;

    /// <summary>Help, shown when the arguments do not match a command.</summary>
    private const string Usage = """
        Usage:
          aegisest import <database> <file>            Adds or updates profiles and devices.
          aegisest enroll <database> <device> <profile>  Opens enrollment and shows the code, once.
          aegisest disable <database> <device>         Refuses a device for a time.
          aegisest enable <database> <device>          Accepts a disabled device again.
          aegisest ban <database> <device> <reason>    Refuses a device and revokes its certificates.
          aegisest reinstate <database> <device>       Lifts a ban. The device must enroll again.
          aegisest issuance <database>                 Tells whether certificates are issued.
          aegisest issuance-stop <database> <reason>   Refuses every enrollment and renewal.
          aegisest issuance-resume <database> [--without-records]  Accepts them again.
          aegisest status <database> <device>          Shows a device and its certificates.
          aegisest late <database>                     Lists the certificates that should have been renewed.
          aegisest unknown <database>                  Lists the certificates that AegisEST should know but does not.
          aegisest audit <database> [<device>]         Shows the last events of the audit log.
          aegisest audit-check <database>              Checks that the audit log was not altered.
          aegisest audit-export <database> <file>      Writes the whole audit log to a new file.
          aegisest backup <database> <file>            Copies the database.
          aegisest restored <database>                 Stops the issuance after a restore made with another tool.
        """;

    /// <summary>
    /// Runs a command. The result is 0 if it succeeded, 1 if it failed, and 2 if the arguments are wrong.
    /// </summary>
    public static async Task<int> RunAsync(string[] arguments, TextWriter output, TextWriter error)
    {
        try
        {
            // The form of each command is checked here once: its name, and the exact number of arguments.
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
                case ["issuance", var database]:
                    await ShowIssuanceAsync(database, null, output).ConfigureAwait(false);
                    return 0;
                case ["issuance-stop", var database, var reason] when !string.IsNullOrWhiteSpace(reason):
                    await ShowIssuanceAsync(
                        database, s => IssuanceControl.Stop(s, reason, Author, TimeProvider.System.GetUtcNow()), output)
                        .ConfigureAwait(false);
                    return 0;
                case ["issuance-resume", var database]:
                    await ShowIssuanceAsync(database, s => Resume(s, false), output).ConfigureAwait(false);
                    return 0;
                case ["issuance-resume", var database, "--without-records"]:
                    await ShowIssuanceAsync(database, s => Resume(s, true), output).ConfigureAwait(false);
                    return 0;
                case ["restored", var database]:
                    await ShowIssuanceAsync(
                        database, s => s.DeclareRestored(Author, TimeProvider.System.GetUtcNow()), output)
                        .ConfigureAwait(false);
                    return 0;
                case ["status", var database, var device]:
                    await ShowAsync(database, device, output).ConfigureAwait(false);
                    return 0;
                case ["late", var database]:
                    await ListLateAsync(database, output).ConfigureAwait(false);
                    return 0;
                case ["unknown", var database]:
                    await ListUnknownAsync(database, output).ConfigureAwait(false);
                    return 0;
                case ["audit", var database]:
                    await ShowAuditAsync(database, null, output).ConfigureAwait(false);
                    return 0;
                case ["audit", var database, var device]:
                    await ShowAuditAsync(database, device, output).ConfigureAwait(false);
                    return 0;
                case ["audit-check", var database]:
                    return await CheckAuditAsync(database, null, output, error).ConfigureAwait(false);
                case ["audit-export", var database, var file]:
                    return await CheckAuditAsync(database, file, output, error).ConfigureAwait(false);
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

        // Expected failures: one line is enough. Anything else is a defect, and keeps its details.
        catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException
            or UnauthorizedAccessException or DbException)
        {
            await error.WriteLineAsync(e.Message).ConfigureAwait(false);
            return 1;
        }
    }

    /// <summary>Account that runs the command.</summary>
    private static AuditAuthor Author { get; } =
        new(AuditAuthorKind.Operator, $"{Environment.UserDomainName}\\{Environment.UserName}");

    /// <summary>Opens the database. A mistyped path must not create an empty one.</summary>
    private static SqliteStore OpenExisting(string database) => File.Exists(database)
        ? SqliteStore.Open(database, TimeProvider.System)
        : throw new FileNotFoundException($"{database} does not exist.");

    /// <summary>Adds or updates the content of a file. It is the only command that can create the database.</summary>
    private static async Task ImportAsync(string database, string file, TextWriter output)
    {
        var inventory = ConfigurationFile.Read<InventoryFile>(file);
        var folder = Path.GetDirectoryName(Path.GetFullPath(file))!;
        using var store = SqliteStore.Open(database, TimeProvider.System);
        await store.ChangeAsync(session => inventory.Apply(session, folder, Author, TimeProvider.System.GetUtcNow()), default).ConfigureAwait(false);
        await output.WriteLineAsync($"{inventory.Profiles.Count} profiles and {inventory.Devices.Count} devices saved.")
            .ConfigureAwait(false);
    }

    /// <summary>Opens enrollment and shows the code, which is not kept anywhere.</summary>
    private static async Task<int> EnrollAsync(
        string database, string name, string profile, TextWriter output, TextWriter error)
    {
        using var store = OpenExisting(database);
        var device = await store.TransactAsync(s => s.FindDevice(name), default).ConfigureAwait(false);
        var service = new EnrollmentService(store, new Unused(), TimeProvider.System, new());
        var code = device is null
            ? null
            : await service.OpenEnrollmentAsync(device.Id, profile, Author, default).ConfigureAwait(false);

        // One message for the three cases: the command "status" tells which one it is.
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

    /// <summary>Finds a device, or cancels the command.</summary>
    private static Device Find(StorageSession session, string name) =>
        session.FindDevice(name) ?? throw new InvalidDataException($"The device {name} does not exist.");

    /// <summary>Changes the state of a device, then shows it.</summary>
    private static async Task ChangeAsync(
        string database, string name, Action<IEnrollmentSession, Guid, AuditAuthor, DateTimeOffset> change, TextWriter output)
    {
        using var store = OpenExisting(database);
        var device = await store.ChangeAsync(
            session =>
            {
                change(session, Find(session, name).Id, Author, TimeProvider.System.GetUtcNow());
                return Find(session, name);
            },
            default).ConfigureAwait(false);
        await output.WriteLineAsync(Describe(device)).ConfigureAwait(false);
    }

    /// <summary>Bans a device, and says what a ban does not do.</summary>
    private static async Task BanAsync(string database, string name, string reason, TextWriter output)
    {
        using var store = OpenExisting(database);
        var count = await store.ChangeAsync(
            session => DeviceLifecycle.Ban(
                session, Find(session, name).Id, reason, Author, TimeProvider.System.GetUtcNow()),
            default).ConfigureAwait(false);
        await output.WriteLineAsync($"""
            {name} is banned: AegisEST refuses it from now on.
            Certificates to revoke: {count}. The control program does it. Follow it with "aegisest status".
            This does not disconnect the device: its certificates may be accepted until each system reads the next CRL.
            Certificates obtained without AegisEST are not known here, and are not revoked.
            """).ConfigureAwait(false);
    }

    /// <summary>Changes the issuance if asked, then tells whether it is stopped.</summary>
    private static async Task ShowIssuanceAsync(
        string database, Action<StorageSession>? change, TextWriter output)
    {
        using var store = OpenExisting(database);
        var stop = await store.ChangeAsync(
            session =>
            {
                change?.Invoke(session);
                return session.FindIssuanceStop();
            },
            default).ConfigureAwait(false);
        await output.WriteLineAsync(stop is null
            ? "The issuance is not stopped."
            : $"The issuance is STOPPED since {Format(stop.At)}, by {Clean(stop.Author ?? "-")}: {Clean(stop.Reason)}")
            .ConfigureAwait(false);
        if (stop is { Restore: not RestoreState.None })
        {
            await output.WriteLineAsync(stop.Restore == RestoreState.RecordsRead
                ? "This database was restored. The records of the authority have been read since: see \"aegisest unknown\"."
                : "This database was restored. The records of the authority have not been read since.")
                .ConfigureAwait(false);
        }
    }

    /// <summary>Resumes the issuance, or tells what to do first.</summary>
    private static void Resume(StorageSession session, bool withoutRecords)
    {
        if (!withoutRecords && session.FindIssuanceStop() is { Restore: RestoreState.RecordsNotRead })
        {
            throw new InvalidOperationException("""
                This database was restored, and the records of the authority have not been read since. Start the control
                program: it reads them within a few minutes. If the authority no longer exists, add --without-records.
                """);
        }

        IssuanceControl.Resume(session, Author, TimeProvider.System.GetUtcNow(), withoutRecords);
    }

    /// <summary>Shows a device and its certificates that have not expired.</summary>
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
                $"{(certificate.Profile.Length > 0 ? certificate.Profile : "issued elsewhere")}\t{parsed.SerialNumber}\texpires {Format(certificate.NotAfter)}\t{Describe(certificate)}")
                .ConfigureAwait(false);
        }
    }

    /// <summary>Describes the state of a device.</summary>
    private static string Describe(Device device) =>
        $"{device.Name}: {device.State}"
        + (device.StateReason is { } reason ? $" ({reason})" : "")
        + (device.EnrollmentRequired ? ", new enrollment required" : "");

    /// <summary>Describes a certificate. A revocation is only certain once it was seen in a CRL.</summary>
    private static string Describe(CertificateRecord certificate) => certificate switch
    {
        { State: CertificateState.Active } => "active",
        { State: CertificateState.Replaced } => "replaced, still valid",
        { State: CertificateState.Linked } => "linked, still valid",
        { State: CertificateState.Revoked, PublishedAt: { } seen } => $"revoked, seen in the CRL {Format(seen)}",
        { State: CertificateState.Revoked } => "revoked, not seen in a CRL yet",
        { RevocationError: { } error } => $"NOT REVOKED, {certificate.RevocationAttempts} attempts: {error}",
        _ => "NOT REVOKED, waiting for the control program",
    };

    /// <summary>Writes a date, always in UTC and in the same format, whatever the settings of the computer.</summary>
    private static string Format(DateTimeOffset date) =>
        date.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    /// <summary>Lists the renewals that did not take place.</summary>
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

    /// <summary>Lists the certificates of the authority that AegisEST did not issue.</summary>
    private static async Task ListUnknownAsync(string database, TextWriter output)
    {
        using var store = OpenExisting(database);
        var certificates = await store.ChangeAsync(
            s => s.ListUnknownCertificates(TimeProvider.System.GetUtcNow()), default).ConfigureAwait(false);
        foreach (var certificate in certificates)
        {
            string[] values =
            [
                certificate.Kind == UnknownCertificateKind.NotApproved ? "NOT APPROVED" : "issued elsewhere",
                certificate.SerialNumber, certificate.CommonName ?? "-", certificate.Requester,
                $"request {certificate.Request}", $"expires {Format(certificate.NotAfter)}",
                $"found {Format(certificate.FoundAt)}",
            ];
            await output.WriteLineAsync(string.Join('\t', values.Select(Clean))).ConfigureAwait(false);
        }
    }

    /// <summary>Shows the last events, for all the devices or one of them.</summary>
    private static async Task ShowAuditAsync(string database, string? name, TextWriter output)
    {
        using var store = OpenExisting(database);
        var events = await store.ChangeAsync(
            s => s.ListAuditEvents(name is null ? null : Find(s, name).Name, ShownEvents), default)
            .ConfigureAwait(false);
        foreach (var (sequence, entry, _, _) in events)
        {
            var author = entry.Author.Name is { } account ? $"{entry.Author.Kind} {account}" : $"{entry.Author.Kind}";
            string?[] values =
            [
                sequence.ToString(CultureInfo.InvariantCulture),
                entry.At.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture), author,
                entry.Action.ToString(), entry.Result.ToString(), entry.Device, entry.Profile, entry.SerialNumber,
                entry.Source, entry.Detail,
            ];
            await output.WriteLineAsync(string.Join('\t', values.Select(v => v is null ? "-" : Clean(v))))
                .ConfigureAwait(false);
        }
    }

    /// <summary>A text from elsewhere must not be able to imitate another line or to control the terminal.</summary>
    private static string Clean(string text) => string.Concat(text.Select(c => char.IsControl(c) ? ' ' : c));

    /// <summary>Checks the whole log, and writes it to a file first if asked.</summary>
    private static async Task<int> CheckAuditAsync(
        string database, string? target, TextWriter output, TextWriter error)
    {
        IReadOnlyList<AuditEvent> events;
        IReadOnlyList<SentPosition> sent;
        using (var store = OpenExisting(database))
        {
            (events, sent) = await store.ChangeAsync(s => (s.ListAuditEvents(), s.ListSentPositions()), default)
                .ConfigureAwait(false);
        }

        if (target is not null)
        {
            // An altered log is exported as well: it is evidence.
            var file = new FileStream(target, FileMode.CreateNew);
            await using (file.ConfigureAwait(false))
            {
                await AuditExport.WriteAsync(events, file).ConfigureAwait(false);
            }
        }

        var check = AuditChain.Check(events);
        if (!check.IsIntact)
        {
            await error.WriteLineAsync($"The audit log was ALTERED after event {check.Last}.").ConfigureAwait(false);
            return 1;
        }

        var count = check.Last - check.First + 1;
        await output.WriteLineAsync($"{count} events, intact. Last hash: {check.LastHash}").ConfigureAwait(false);
        if (check.First > 1)
        {
            await output.WriteLineAsync(
                $"The events up to {check.First - 1} were removed at the end of the retention period.")
                .ConfigureAwait(false);
        }

        // An administrator can compare the last hash with the one that the syslog server received.
        foreach (var position in sent)
        {
            await output.WriteLineAsync(string.Create(
                CultureInfo.InvariantCulture,
                $"Sent to {position.Server}: up to event {position.Sequence} on {position.At.UtcDateTime:yyyy-MM-dd HH:mm} UTC"))
                .ConfigureAwait(false);
        }

        return 0;
    }

    /// <summary>Opening enrollment never looks at a CRL.</summary>
    private sealed class Unused : IRevocationStatus
    {
        public RevocationAnswer Check(X509Certificate2 certificate) => RevocationAnswer.Unknown;
    }
}

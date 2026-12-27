//===============================================================================================================
// Name        : AuditLogTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the audit log in the database.
// Description : What the commands record, refusal of any change, search for alterations, and export.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AuditLogTests
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisEST.Audit;
using AegisEST.Inventory;
using AegisEST.Revocation;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>The audit log in the real database, and the commands that read it.</summary>
public sealed class AuditLogTests : IAsyncDisposable
{
    private readonly Programs _programs = new();
    private readonly ECDsa _key = World.NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private Task<IReadOnlyList<AuditEvent>> Events => _programs.Read(s => s.ListAuditEvents());

    public ValueTask DisposeAsync()
    {
        _key.Dispose();
        return _programs.DisposeAsync();
    }

    [Fact]
    public async Task Import_records_only_what_changes()
    {
        await _programs.Import(Programs.Inventory);
        var events = await Events;
        Assert.Equal(
            [
                (AuditAction.ProfileSaved, null, "web"), (AuditAction.LabelSaved, null, "web"),
                (AuditAction.LabelSaved, null, "web"), (AuditAction.DeviceAdded, "sw-lab-01", null),
                (AuditAction.AuthorizationSaved, "sw-lab-01", "web"),
            ],
            events.Select(e => (e.Entry.Action, e.Entry.Device, e.Entry.Profile)));
        Assert.Contains(Environment.UserName, events[0].Entry.Author.Name, StringComparison.Ordinal);
        Assert.Contains("LabWeb", events[0].Entry.Detail, StringComparison.Ordinal);
        Assert.Contains(World.Dns, events[^1].Entry.Detail, StringComparison.Ordinal);

        await _programs.Import(Programs.Inventory);
        Assert.Equal(5, (await Events).Count);

        var changed = JsonSerializer.Serialize(Programs.Inventory).Replace("O=Example, CN=", "CN=", StringComparison.Ordinal);
        await _programs.Import(JsonSerializer.Deserialize<JsonElement>(changed));
        Assert.Equal(AuditAction.AuthorizationSaved, (await Events)[5].Entry.Action);
        Assert.Equal(6, (await Events).Count);
    }

    [Fact]
    public async Task Failed_command_records_nothing()
    {
        await _programs.Import(Programs.Inventory);
        Assert.Equal(1, (await Programs.Command("reinstate", _programs.Database, "sw-lab-01")).Code);
        Assert.Equal(5, (await Events).Count);
    }

    [Theory]
    [InlineData("UPDATE AuditEvents SET Detail = 'x' WHERE Sequence = 2")]
    [InlineData("DELETE FROM AuditEvents WHERE Sequence = 5")]
    [InlineData("INSERT OR REPLACE INTO AuditEvents SELECT * FROM AuditEvents WHERE Sequence = 2")]
    [InlineData("""
        INSERT INTO AuditEvents (Sequence, At, AuthorKind, Action, Result, PreviousHash, Hash)
        VALUES (6, 0, 'Service', 'DeviceBanned', 'Success', 'x', 'y')
        """)]
    public async Task Database_refuses_to_change_the_log(string sql)
    {
        await _programs.Import(Programs.Inventory);
        await Assert.ThrowsAsync<SqliteException>(() => _programs.Read(s => s.Context.Database.ExecuteSqlRaw(sql)));
        Assert.Equal(0, (await Programs.Command("audit-check", _programs.Database)).Code);
    }

    [Fact]
    public async Task Check_reports_a_log_changed_behind_the_back_of_the_database()
    {
        await _programs.Import(Programs.Inventory);
        var last = (await Events)[^1];
        var (code, output, _) = await Programs.Command("audit-check", _programs.Database);
        Assert.Equal(0, code);
        Assert.Contains($"5 events, intact. Last hash: {last.Hash}", output, StringComparison.Ordinal);

        await _programs.Read(s => s.Context.Database.ExecuteSqlRaw(
            "DROP TRIGGER AuditEvents_NoUpdate; UPDATE AuditEvents SET Detail = 'x' WHERE Sequence = 3"));
        (code, _, var error) = await Programs.Command("audit-check", _programs.Database);
        Assert.Equal(1, code);
        Assert.Contains("ALTERED after event 2", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Log_is_shown_for_all_devices_or_one()
    {
        await _programs.Import(Programs.Inventory);
        await Programs.Command("ban", _programs.Database, "sw-lab-01", "stolen\r\n7\tforged");
        var (code, output, _) = await Programs.Command("audit", _programs.Database);
        Assert.Equal(0, code);
        var lines = output.TrimEnd().Split(Environment.NewLine);
        Assert.Equal(6, lines.Length);
        Assert.StartsWith("6\t", lines[5], StringComparison.Ordinal);
        Assert.Contains("DeviceBanned\tSuccess\tsw-lab-01", lines[5], StringComparison.Ordinal);
        Assert.EndsWith("stolen  7 forged", lines[5], StringComparison.Ordinal);

        (_, output, _) = await Programs.Command("audit", _programs.Database, "SW-lab-01");
        Assert.Equal(3, output.TrimEnd().Split(Environment.NewLine).Length);
        Assert.Equal(1, (await Programs.Command("audit", _programs.Database, "unknown")).Code);
    }

    [Fact]
    public async Task Only_the_last_events_are_shown()
    {
        await _programs.Import(Programs.Inventory);
        for (var i = 0; i < 30; i++)
        {
            await Programs.Command("disable", _programs.Database, "sw-lab-01");
            await Programs.Command("enable", _programs.Database, "sw-lab-01");
        }

        var (_, output, _) = await Programs.Command("audit", _programs.Database);
        var lines = output.TrimEnd().Split(Environment.NewLine);
        Assert.Equal(50, lines.Length);
        Assert.StartsWith("16\t", lines[0], StringComparison.Ordinal);
        Assert.StartsWith("65\t", lines[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_holds_everything_and_never_replaces_a_file()
    {
        await _programs.Import(Programs.Inventory);
        await Programs.Command("ban", _programs.Database, "sw-lab-01", "volé\n");
        var file = _programs.In("audit.jsonl");
        var (code, output, _) = await Programs.Command("audit-export", _programs.Database, file);
        Assert.Equal(0, code);
        Assert.Contains("6 events, intact", output, StringComparison.Ordinal);
        var lines = await File.ReadAllLinesAsync(file, Cancellation);
        Assert.Equal(6, lines.Length);
        var last = JsonDocument.Parse(lines[5]).RootElement;
        var expected = (await Events)[5];
        Assert.Equal(6, last.GetProperty("sequence").GetInt64());
        Assert.Equal(expected.Hash, last.GetProperty("hash").GetString());
        Assert.Equal(expected.PreviousHash, last.GetProperty("previousHash").GetString());
        Assert.Equal("volé\n", last.GetProperty("detail").GetString());
        Assert.Equal("DeviceBanned", last.GetProperty("action").GetString());
        Assert.Equal(expected.Entry.At, last.GetProperty("at").GetDateTimeOffset());
        Assert.Equal(1, (await Programs.Command("audit-export", _programs.Database, file)).Code);
    }

    [Fact]
    public async Task Code_sent_over_the_network_is_nowhere_in_the_database()
    {
        await _programs.Import(Programs.Inventory);
        await _programs.StartControl();
        var address = await _programs.StartGateway();
        using var client = _programs.Client(address);
        var code = await _programs.Open();
        var response = await client.SendAsync(Programs.Post("simpleenroll", World.Request(_key), code), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            [AuditAction.EnrollmentOpened, AuditAction.CertificateRequested, AuditAction.CertificateIssued],
            (await Events).Skip(5).Select(e => e.Entry.Action));
        Assert.Equal("127.0.0.1", (await Events)[6].Entry.Source);
        await Programs.Command("backup", _programs.Database, _programs.In("copy.db"));
        var content = Encoding.Latin1.GetString(await File.ReadAllBytesAsync(_programs.In("copy.db"), Cancellation));
        Assert.Contains("sw-lab-01", content, StringComparison.Ordinal);
        Assert.DoesNotContain(code, content, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Revocation_is_recorded_until_the_crl()
    {
        await _programs.Import(Programs.Inventory);
        var clock = new Clock { Now = DateTimeOffset.UtcNow };
        var der = _programs.Authority.Issue(World.Request(_key)).Certificate;
        using var parsed = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der);
        await _programs.Read(s =>
        {
            s.Save(new CertificateRecord(
                Convert.ToHexString(SHA256.HashData(der)), der, s.FindDevice("sw-lab-01")!.Id, "web", "BB",
                clock.Now, clock.Now.AddDays(10), CertificateState.Revoking));
            return true;
        });
        var lists = new RevocationLists(clock);
        using (var store = SqliteStore.Open(_programs.Database, clock))
        {
            var authority = new FailingOnce();
            using var run = new RevocationRun(store, lists, clock, NullLogger<RevocationRun>.Instance, authority);
            await run.RunOnceAsync(Cancellation);
            clock.Now += TimeSpan.FromMinutes(1);
            await run.RunOnceAsync(Cancellation);
            Assert.Null(lists.Update(_programs.Authority.Crl(1, der), _programs.Authority.Chain));
            await run.RunOnceAsync(Cancellation);
            await run.RunOnceAsync(Cancellation);
        }

        AuditEntry Entry(AuditAction action, AuditResult result) =>
            new(clock.Now, new(AuditAuthorKind.Service), action, result)
            {
                Device = "sw-lab-01",
                Profile = "web",
                SerialNumber = parsed.SerialNumber,
            };
        Assert.Equal(
            [
                Entry(AuditAction.CertificateRevoked, AuditResult.Failed) with
                {
                    At = clock.Now.AddMinutes(-1), Detail = "The authority is stopped.",
                },
                Entry(AuditAction.CertificateRevoked, AuditResult.Success),
                Entry(AuditAction.RevocationPublished, AuditResult.Success),
            ],
            (await Events).Skip(5).Select(e => e.Entry));
    }

    private sealed class FailingOnce : CA.ICertificateRevoker
    {
        private int _calls;

        public Task<string?> RevokeAsync(byte[] certificate, CancellationToken cancellationToken) =>
            Task.FromResult(_calls++ == 0 ? "The authority is stopped." : null);
    }
}

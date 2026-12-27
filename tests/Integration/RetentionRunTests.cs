//===============================================================================================================
// Name        : RetentionRunTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the retention period of the audit log.
// Description : Which events are removed, what remains to be checked, syslog, and protection of the database.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.RetentionRunTests
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AegisEST.Tests.Integration;

/// <summary>Removal of the oldest events of the audit log.</summary>
public sealed class RetentionRunTests : IAsyncDisposable
{
    private readonly Programs _programs = new();
    private readonly Clock _clock = new() { Now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero) };
    private readonly Messages _messages = new();
    private readonly SqliteStore _store;

    public RetentionRunTests() => _store = SqliteStore.Open(_programs.Database, _clock);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private Task<IReadOnlyList<AuditEvent>> Events => _programs.Read(s => s.ListAuditEvents());

    public ValueTask DisposeAsync()
    {
        _store.Dispose();
        return _programs.DisposeAsync();
    }

    [Fact]
    public async Task Old_events_are_removed_and_the_rest_can_still_be_checked()
    {
        await Record(400, 398, 397, 366, 364, 1);
        var before = await Events;
        await Run().RunOnceAsync(Cancellation);

        var after = await Events;
        Assert.Equal([5, 6, 7], after.Select(e => e.Sequence));
        Assert.Equal(before.Skip(4), after.Take(2));
        var removal = after[^1].Entry;
        Assert.Equal(
            (AuditAction.AuditLogShortened, AuditResult.Success, new(AuditAuthorKind.Service), _clock.Now),
            (removal.Action, removal.Result, removal.Author, removal.At));
        Assert.Contains("4", removal.Detail, StringComparison.Ordinal);
        Assert.Contains(before[3].Hash, removal.Detail, StringComparison.Ordinal);

        var (code, output, _) = await Programs.Command("audit-check", _programs.Database);
        Assert.Equal(0, code);
        Assert.Contains($"3 events, intact. Last hash: {after[^1].Hash}", output, StringComparison.Ordinal);
        Assert.Contains("up to 4 were removed", output, StringComparison.Ordinal);

        var file = _programs.In("audit.jsonl");
        Assert.Equal(0, (await Programs.Command("audit-export", _programs.Database, file)).Code);
        Assert.Equal(3, (await File.ReadAllLinesAsync(file, Cancellation)).Length);
    }

    [Fact]
    public async Task Log_can_be_shortened_again_and_goes_on()
    {
        await Record(400, 10);
        await Run().RunOnceAsync(Cancellation);
        _clock.Now += TimeSpan.FromDays(400);
        await Record(0);
        await Run().RunOnceAsync(Cancellation);
        await Record(0);
        Assert.Equal([4, 5, 6], (await Events).Select(e => e.Sequence));
        Assert.Equal(0, (await Programs.Command("audit-check", _programs.Database)).Code);
    }

    [Fact]
    public async Task Log_whose_events_are_all_old_keeps_the_trace_of_the_removal()
    {
        await Record(400, 399);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal((3, AuditAction.AuditLogShortened), Assert.Single((await Events).Select(e => (e.Sequence, e.Entry.Action))));
        Assert.Equal(0, (await Programs.Command("audit-check", _programs.Database)).Code);
    }

    [Theory]
    [InlineData(371, false)]
    [InlineData(373, true)]
    public async Task Events_are_removed_by_groups_of_a_week(int age, bool removed)
    {
        // Otherwise, a quiet log would hold little more than its own removals.
        await Record(age, 366, 0);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal(removed ? [3, 4] : [1, 2, 3], (await Events).Select(e => e.Sequence));
    }

    [Fact]
    public async Task Nothing_is_removed_without_a_period()
    {
        await Record(4000, 0);
        await Run(days: null).RunOnceAsync(Cancellation);
        Assert.Equal(2, (await Events).Count);
    }

    [Fact]
    public async Task Event_recorded_while_the_clock_was_wrong_does_not_leave_a_gap()
    {
        await Record(400, 10, 400, 0);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([2, 3, 4, 5], (await Events).Select(e => e.Sequence));
    }

    [Fact]
    public async Task Altered_log_is_kept_as_evidence()
    {
        await Record(400, 399, 0);
        await _store.ChangeAsync(
            s => s.Context.Database.ExecuteSqlRaw(
                "DROP TRIGGER AuditEvents_NoUpdate; UPDATE AuditEvents SET Detail = 'x' WHERE Sequence = 2"),
            Cancellation);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([1, 2, 3], (await Events).Select(e => e.Sequence));
        Assert.Equal((LogLevel.Critical, 135), Assert.Single(_messages.Written));
    }

    [Fact]
    public async Task Event_is_removed_only_after_the_syslog_server_received_it()
    {
        using var key = World.NewKey();
        using var issued = X509CertificateLoader.LoadCertificate(
            _programs.Authority.Issue(World.Request(key, "CN=localhost", "localhost")).Certificate);
        using var joined = issued.CopyWithPrivateKey(key);
        using var certificate = X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
        await using var server = new SyslogServer(certificate);
        var syslog = new SyslogOptions { Server = $"localhost:{server.Port}", AuthorityFile = _programs.In("ca.pem") };
        var messages = new Messages();
        Task Send() => new SyslogRun(_store, _clock, messages.For<SyslogRun>(), syslog.CreateSender()).RunOnceAsync(Cancellation);

        await Record(400, 399, 398);
        await Run(syslog).RunOnceAsync(Cancellation);
        Assert.Equal([1, 2, 3], (await Events).Select(e => e.Sequence));

        // The last event that the server received stays: it is compared before each sending.
        await Send();
        await Record(397);
        await Run(syslog).RunOnceAsync(Cancellation);
        Assert.Equal([3, 4, 5], (await Events).Select(e => e.Sequence));
        await Send();
        Assert.Equal([1, 2, 3, 4, 5], server.Numbers);

        // If this server is replaced for a time, it misses the events removed meanwhile. That is not an alteration.
        _clock.Now += TimeSpan.FromDays(400);
        await Record(0);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([6, 7], (await Events).Select(e => e.Sequence));
        await Send();
        Assert.Equal([1, 2, 3, 4, 5, 6, 7], server.Numbers);
        Assert.Empty(messages.Written);
    }

    [Fact]
    public async Task Position_that_does_not_match_the_log_proves_nothing()
    {
        await Record(400, 399, 0);
        var syslog = new SyslogOptions { Server = "logs.example.com" };
        await _store.ChangeAsync(
            s =>
            {
                s.Save(new SentPosition(syslog.CreateSender().Server, 3, "another", _clock.Now));
                return 0;
            },
            Cancellation);
        await Run(syslog).RunOnceAsync(Cancellation);
        Assert.Equal(3, (await Events).Count);
    }

    [Theory]
    [InlineData("DELETE FROM AuditEvents WHERE Sequence = 1")]
    [InlineData("DELETE FROM AuditEvents")]
    public async Task Database_refuses_a_removal_that_is_not_recorded(string sql)
    {
        await Record(400, 399, 0);
        await Assert.ThrowsAsync<SqliteException>(() => Execute(sql));

        // Nor any other after a recorded one.
        await Run().RunOnceAsync(Cancellation);
        await Assert.ThrowsAsync<SqliteException>(() => Execute(sql.Replace("= 1", "= 3", StringComparison.Ordinal)));
        await Assert.ThrowsAsync<SqliteException>(() => Execute(sql.Replace("= 1", "= 4", StringComparison.Ordinal)));
        Assert.Equal([3, 4], (await Events).Select(e => e.Sequence));
    }

    [Theory]
    [InlineData(29)]
    [InlineData(36501)]
    [InlineData(-1)]
    public void Period_must_be_reasonable(int days) =>
        Assert.Throws<InvalidDataException>(() => ControlHost.Build(Options(days)));

    [Fact]
    public async Task Program_removes_the_old_events()
    {
        // The program uses the real clock.
        await Record(4000, 0);
        _programs.AuditRetentionDays = 365;
        await _programs.StartControl();
        for (var i = 0; i < 100 && (await Events)[0].Sequence == 1; i++)
        {
            await Task.Delay(100, Cancellation);
        }

        Assert.NotEqual(1, (await Events)[0].Sequence);
    }

    private ControlOptions Options(int? days) => new()
    {
        Database = _programs.Database,
        Channel = _programs.Channel,
        AuditRetentionDays = days,
    };

    private Task<int> Execute(string sql) =>
        _store.ChangeAsync(s => s.Context.Database.ExecuteSqlRaw(sql), Cancellation);

    /// <summary>Records events that happened some days ago.</summary>
    private Task<int> Record(params int[] ages) => _store.ChangeAsync(
        s =>
        {
            foreach (var age in ages)
            {
                s.Record(new(_clock.Now.AddDays(-age), World.Operator, AuditAction.DeviceDisabled, AuditResult.Success));
            }

            return 0;
        },
        Cancellation);

    private RetentionRun Run(SyslogOptions? syslog = null, int? days = 365) =>
        new(Options(days), _store, _clock, _messages.For<RetentionRun>(), syslog?.CreateSender());

    /// <summary>Keeps the level and the number of the warnings and errors.</summary>
    private sealed class Messages : ILoggerProvider
    {
        public List<(LogLevel Level, int Number)> Written { get; } = [];

        public ILogger<T> For<T>() => LoggerFactory.Create(b => b.AddProvider(this)).CreateLogger<T>();

        public ILogger CreateLogger(string categoryName) => new Writer(Written);

        public void Dispose()
        {
        }

        private sealed class Writer(List<(LogLevel Level, int Number)> written) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

            public void Log<TState>(
                LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter) => written.Add((logLevel, eventId.Id));
        }
    }
}

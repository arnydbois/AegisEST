//===============================================================================================================
// Name        : LogFilesTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the files of the technical log.
// Description : Content, one file a day, removal of the old ones, limits, and use by the three programs.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.LogFilesTests
//===============================================================================================================

using AegisEST.CA;
using AegisEST.Channel;
using AegisEST.CrlPublisher;
using AegisEST.Gateway;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Tests.Integration;

/// <summary>The technical log in the folder that the administrator chose.</summary>
public sealed class LogFilesTests : IAsyncDisposable
{
    private readonly Programs _programs = new();
    private readonly Clock _clock = new() { Now = new(2026, 12, 27, 9, 30, 5, 120, TimeSpan.Zero) };
    private readonly string _folder;

    public LogFilesTests() => _folder = Directory.CreateDirectory(_programs.In("logs")).FullName;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private IEnumerable<string> Files => Directory.GetFiles(_folder).Select(f => Path.GetFileName(f)!).Order();

    public ValueTask DisposeAsync() => _programs.DisposeAsync();

    [Fact]
    public void Message_is_one_line_with_its_date_level_number_and_source()
    {
        Write(Logger(), LogLevel.Warning, 301, "refused");
        Assert.Equal(["2026-12-27T09:30:05.120Z Warning 301 Source: refused"], Read("Test-2026-12-27.log"));
    }

    [Fact]
    public void Text_from_a_client_cannot_imitate_another_message()
    {
        Write(Logger(), LogLevel.Warning, 301, "x\r\n2026-12-27T09:30:05.120Z Critical 122 Source: forged\u0085\u2028\u001b[31m");
        var line = Assert.Single(Read("Test-2026-12-27.log"));
        Assert.DoesNotContain(line, c => char.IsControl(c) || c == '\u2028');
    }

    [Fact]
    public void Error_is_followed_by_its_details()
    {
        Logger().Log(LogLevel.Error, new EventId(131), "failed", new IOException("cut\nforged"), (s, _) => s);
        var lines = Read("Test-2026-12-27.log");
        Assert.EndsWith("Error 131 Source: failed", lines[0], StringComparison.Ordinal);
        Assert.Equal(["    System.IO.IOException: cut", "    forged"], lines[1..]);
    }

    [Fact]
    public void Each_day_has_its_file_and_the_old_ones_are_removed()
    {
        string[] others = ["Other-2020-01-01.log", "Test-2020-01-01.txt", "Test-2020-13-01.log", "Test-2020-01-01.log.zip"];
        foreach (var name in others.Append("Test-2020-01-01.log"))
        {
            File.WriteAllText(Path.Combine(_folder, name), "");
        }

        // At the start, then at each change of day.
        var logger = Logger(new() { Folder = _folder, KeptDays = 2 });
        Assert.DoesNotContain("Test-2020-01-01.log", Files);
        for (var i = 0; i < 4; i++)
        {
            Write(logger, LogLevel.Information, i, "x");
            _clock.Now += TimeSpan.FromDays(1);
        }

        Assert.Equal(
            others.Concat(["Test-2026-12-28.log", "Test-2026-12-29.log", "Test-2026-12-30.log"]).Order(), Files);
    }

    [Fact]
    public void File_of_a_day_has_a_largest_size()
    {
        // Anyone can make the gateway write: it must not fill the partition.
        var logger = new LogFileProvider(new() { Folder = _folder }, "Test", _clock) { LargestFile = 1000 }.CreateLogger("Source");
        for (var i = 0; i < 100; i++)
        {
            Write(logger, LogLevel.Information, i, "message");
        }

        var lines = Read("Test-2026-12-27.log");
        Assert.InRange(lines.Length, 10, 25);
        Assert.Contains("full", lines[^1], StringComparison.Ordinal);
        Assert.Single(lines, l => l.Contains("full", StringComparison.Ordinal));

        _clock.Now += TimeSpan.FromDays(1);
        Write(logger, LogLevel.Information, 1, "message");
        Assert.Single(Read("Test-2026-12-28.log"));
    }

    [Fact]
    public void Program_goes_on_when_the_folder_disappears()
    {
        var logger = Logger();
        Write(logger, LogLevel.Information, 1, "before");
        Directory.Delete(_folder, recursive: true);
        Write(logger, LogLevel.Information, 2, "lost");
        Write(logger, LogLevel.Information, 3, "lost");
        Directory.CreateDirectory(_folder);
        Write(logger, LogLevel.Information, 4, "after");
        var lines = Read("Test-2026-12-27.log");
        Assert.Equal(2, lines.Length);
        Assert.Contains("2 messages", lines[0], StringComparison.Ordinal);
        Assert.EndsWith("after", lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public void Folder_and_duration_must_be_valid()
    {
        Assert.Throws<InvalidDataException>(() => Logger(new() { Folder = "logs" }));
        Assert.Throws<InvalidDataException>(() => Logger(new() { Folder = _folder, KeptDays = 0 }));
        Assert.Throws<InvalidDataException>(() => Logger(new() { Folder = _folder, KeptDays = 3651 }));
        Assert.Throws<DirectoryNotFoundException>(() => Logger(new() { Folder = _programs.In("missing") }));
    }

    [Fact]
    public void Folder_where_nothing_can_be_written_stops_the_program()
    {
        Directory.CreateDirectory(Path.Combine(_folder, "Test-2026-12-27.log"));
        Assert.Throws<UnauthorizedAccessException>(() => Logger());
    }

    [Fact]
    public async Task Three_programs_write_in_the_folder()
    {
        // The messages of the start are enough.
        var logs = new LogOptions { Folder = _folder };
        await using (var control = ControlHost.Build(new()
        {
            Database = _programs.Database,
            Channel = _programs.Channel,
            Logs = logs,
        }))
        {
            await control.StartAsync(Cancellation);
            await control.StopAsync(Cancellation);
        }

        await using (var gateway = GatewayHost.Build(
            new()
            {
                Listen = "127.0.0.1:0",
                Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
                Authority = new() { Adcs = "unused\\unused" },
                Channel = _programs.Channel,
                Logs = logs,
            },
            _programs.Authority))
        {
            await gateway.StartAsync(Cancellation);
            await gateway.StopAsync(Cancellation);
        }

        using (var publisher = PublisherHost.Build(
            new() { Authority = new() { Adcs = "unused\\unused" }, Logs = logs }, new Failing()))
        {
            await publisher.StartAsync(Cancellation);
            for (var i = 0; i < 100 && Files.Count() < 3; i++)
            {
                await Task.Delay(100, Cancellation);
            }

            await publisher.StopAsync(Cancellation);
        }

        Assert.Equal(
            ["AegisEST.CrlPublisher", "AegisEST.Gateway", "AegisEST.Service"],
            Files.Select(f => f[..^"-2026-12-27.log".Length]).Distinct());
    }

    [Fact]
    public void Missing_folder_of_the_database_is_named()
    {
        var error = Assert.Throws<DirectoryNotFoundException>(
            () => SqliteStore.Open(_programs.In(Path.Combine("missing", "test.db")), _clock));
        Assert.Contains("missing", error.Message, StringComparison.Ordinal);
    }

    private static void Write(ILogger logger, LogLevel level, int number, string text) =>
        logger.Log(level, new EventId(number), text, null, (s, _) => s);

    private ILogger Logger(LogOptions? options = null) =>
        new LogFileProvider(options ?? new() { Folder = _folder }, "Test", _clock).CreateLogger("Source");

    private string[] Read(string file) => File.ReadAllLines(Path.Combine(_folder, file));

    /// <summary>Authority that never answers, so that the publisher has something to write.</summary>
    private sealed class Failing : ICrlPublisher
    {
        public Task<byte[]> ReadCrlAsync(CancellationToken cancellationToken) => throw new IOException("stopped");

        public Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
            throw new IOException("stopped");

        public Task PublishAsync(CancellationToken cancellationToken) => throw new IOException("stopped");
    }
}

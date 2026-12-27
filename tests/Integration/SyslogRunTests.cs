//===============================================================================================================
// Name        : SyslogRunTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the copy to a syslog server.
// Description : Order, repetition after a failure, recognition of the server, altered log and configuration.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.SyslogRunTests
//===============================================================================================================

using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>The copy of the audit log on a syslog server.</summary>
public sealed class SyslogRunTests : IAsyncLifetime
{
    private readonly Programs _programs = new();
    private readonly ECDsa _key = World.NewKey();
    private readonly SyslogServer _server;
    private SqliteStore _store = null!;

    public SyslogRunTests() => _server = new(Certificate(_programs.Authority));

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private SyslogOptions Options => new() { Server = $"localhost:{_server.Port}", AuthorityFile = _programs.In("ca.pem") };

    public async ValueTask InitializeAsync()
    {
        // Records five events.
        await _programs.Import(Programs.Inventory);
        _store = SqliteStore.Open(_programs.Database, TimeProvider.System);
    }

    public async ValueTask DisposeAsync()
    {
        _store.Dispose();
        await _server.DisposeAsync();
        await _programs.DisposeAsync();
        _key.Dispose();
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls12 | SslProtocols.Tls13)]
    public async Task Each_event_is_sent_once_and_can_be_checked(SslProtocols protocol)
    {
        _server.Protocols = protocol;
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([1, 2, 3, 4, 5], _server.Numbers);
        var events = await _programs.Read(s => s.ListAuditEvents());
        Assert.Equal(events.Select(e => e.Hash), _server.Received.Select(r => r.GetProperty("hash").GetString()));

        // Even after a restart. Without a new event, there is no connection at all.
        await Run().RunOnceAsync(Cancellation);
        Assert.Single(_server.Clients);
        await Record();
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([1, 2, 3, 4, 5, 6], _server.Numbers);
    }

    [Fact]
    public async Task Long_log_is_sent_completely()
    {
        await _store.ChangeAsync(
            s =>
            {
                for (var i = 0; i < 1200; i++)
                {
                    s.Record(Entry);
                }

                return 0;
            },
            Cancellation);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal(Enumerable.Range(1, 1205).Select(i => (long)i), _server.Numbers);
    }

    [Fact]
    public async Task Events_are_sent_again_when_the_server_stops_in_the_middle()
    {
        _server.BreakAfter = 3;
        await Assert.ThrowsAnyAsync<IOException>(() => Run().RunOnceAsync(Cancellation));
        _server.BreakAfter = null;
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal([1, 2, 3, 1, 2, 3, 4, 5], _server.Numbers);
    }

    [Fact]
    public async Task Server_that_does_not_answer_is_not_awaited_for_ever()
    {
        _server.Silent = true;
        var sender = new SyslogSender("localhost", _server.Port)
        {
            Authorities = Options.CreateSender().Authorities,
            Timeout = TimeSpan.FromSeconds(1),
        };
        await Assert.ThrowsAsync<TimeoutException>(() => Run(sender: sender).RunOnceAsync(Cancellation));
        Assert.Empty(await _store.ChangeAsync(s => s.ListSentPositions(), Cancellation));
    }

    [Fact]
    public async Task Certificate_of_the_server_is_checked()
    {
        // Issued by an authority that the system does not know.
        await Assert.ThrowsAsync<AuthenticationException>(
            () => Run(Options with { AuthorityFile = null }).RunOnceAsync(Cancellation));

        using var other = new LabAuthority(TimeProvider.System);
        await File.WriteAllTextAsync(_programs.In("other.pem"), PemEncoding.WriteString("CERTIFICATE", other.Chain[^1]), Cancellation);
        await Assert.ThrowsAsync<AuthenticationException>(
            () => Run(Options with { AuthorityFile = _programs.In("other.pem") }).RunOnceAsync(Cancellation));

        // The certificate names "localhost" only.
        await Assert.ThrowsAsync<AuthenticationException>(
            () => Run(Options with { Server = $"127.0.0.1:{_server.Port}" }).RunOnceAsync(Cancellation));
        Assert.Empty(_server.Received);
    }

    [Theory]
    [InlineData("sha-1")]
    [InlineData("SHA-256")]
    public async Task Server_can_be_recognized_by_its_fingerprint(string algorithm)
    {
        using var certificate = Certificate(_programs.Authority);
        await using var server = new SyslogServer(certificate);
        var hash = algorithm == "sha-1" ? certificate.GetCertHash() : SHA256.HashData(certificate.RawData);
        var fingerprint = algorithm + ":" + Convert.ToHexString(hash).Chunk(2).Select(c => new string(c)).Aggregate((a, b) => a + ":" + b);

        // The name does not matter.
        var options = new SyslogOptions { Server = $"127.0.0.1:{server.Port}", Fingerprint = fingerprint };
        await Run(options).RunOnceAsync(Cancellation);
        Assert.Equal(5, server.Received.Count);

        await Assert.ThrowsAsync<AuthenticationException>(
            () => Run(options with { Server = $"127.0.0.1:{_server.Port}" }).RunOnceAsync(Cancellation));
        Assert.Empty(_server.Received);
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls12 | SslProtocols.Tls13)]
    public async Task Server_can_forget_the_closing_message_of_TLS(SslProtocols protocol)
    {
        // As rsyslog does with GnuTLS.
        (_server.Protocols, _server.Abrupt) = (protocol, true);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal(5, Assert.Single(await _store.ChangeAsync(s => s.ListSentPositions(), Cancellation)).Sequence);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(300)]
    public async Task Client_shows_its_certificate(int checkDelay)
    {
        // In TLS 1.3, the client can send everything before the server refuses it.
        _server.CertificateRequired = true;
        _server.CheckDelay = TimeSpan.FromMilliseconds(checkDelay);
        await Assert.ThrowsAnyAsync<Exception>(() => Run().RunOnceAsync(Cancellation));
        Assert.Empty(_server.Received);
        Assert.Empty(await _store.ChangeAsync(s => s.ListSentPositions(), Cancellation));

        await Run(Options with
        {
            Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
        }).RunOnceAsync(Cancellation);
        using var expected = X509CertificateLoader.LoadCertificateFromFile(_programs.In("server.pem"));
        Assert.Equal(expected.Thumbprint, Assert.Single(_server.Clients));
        Assert.Equal(5, _server.Received.Count);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task Log_written_again_behind_the_back_of_the_database_is_sent_again(int written)
    {
        await Run().RunOnceAsync(Cancellation);
        await _store.ChangeAsync(
            s => s.Context.Database.ExecuteSqlRaw(
                "DROP TRIGGER AuditEvents_NoDelete; DELETE FROM AuditEvents WHERE Sequence > 3;"),
            Cancellation);
        for (var i = 0; i < written; i++)
        {
            await Record();
        }

        await Run().RunOnceAsync(Cancellation);

        // The server now holds both versions.
        Assert.Equal([1, 2, 3, 4, 5, .. Enumerable.Range(1, 3 + written).Select(i => (long)i)], _server.Numbers);
        await Run().RunOnceAsync(Cancellation);
        Assert.Equal(8 + written, _server.Received.Count);
    }

    [Fact]
    public async Task Another_server_receives_the_whole_log()
    {
        await Run().RunOnceAsync(Cancellation);
        using var certificate = Certificate(_programs.Authority);
        await using var other = new SyslogServer(certificate);
        await Run(Options with { Server = $"localhost:{other.Port}" }).RunOnceAsync(Cancellation);
        Assert.Equal(5, other.Received.Count);
    }

    [Theory]
    [InlineData("")]
    [InlineData("logs.example.com:0")]
    [InlineData("logs.example.com:x")]
    [InlineData("logs.example.com/x")]
    public void Address_must_be_valid(string server) =>
        Assert.Throws<InvalidDataException>(() => new SyslogOptions { Server = server }.CreateSender());

    [Theory]
    [InlineData("0A:1B")]
    [InlineData("md5:0A:1B")]
    [InlineData("sha-256:0A:1B")]
    [InlineData("sha-1:zz")]
    public void Fingerprint_must_be_valid(string fingerprint) => Assert.Throws<InvalidDataException>(
        () => new SyslogOptions { Server = "logs.example.com", Fingerprint = fingerprint }.CreateSender());

    [Fact]
    public void Authorities_and_fingerprint_exclude_each_other()
    {
        var options = Options with { Fingerprint = "sha-1:" + string.Join(':', Enumerable.Repeat("0A", 20)) };
        Assert.Throws<InvalidDataException>(() => options.CreateSender());
        (options with { AuthorityFile = null }).CreateSender();
        File.WriteAllText(_programs.In("empty.pem"), "");
        Assert.Throws<InvalidDataException>(() => (Options with { AuthorityFile = _programs.In("empty.pem") }).CreateSender());
        Assert.ThrowsAny<IOException>(() => (Options with { AuthorityFile = _programs.In("missing.pem") }).CreateSender());
    }

    [Fact]
    public async Task Program_sends_the_log_and_the_command_shows_it()
    {
        _programs.Syslog = Options;
        await _programs.StartControl();
        for (var i = 0; i < 100 && _server.Received.Count < 5; i++)
        {
            await Task.Delay(100, Cancellation);
        }

        Assert.Equal(5, _server.Received.Count);
        var output = "";
        for (var i = 0; i < 50 && !output.Contains("event 5 ", StringComparison.Ordinal); i++)
        {
            output = (await Programs.Command("audit-check", _programs.Database)).Output;
            await Task.Delay(100, Cancellation);
        }

        Assert.Contains($"Sent to {Options.Server}: up to event 5 ", output, StringComparison.Ordinal);
    }

    private static AuditEntry Entry => new(
        DateTimeOffset.UtcNow, World.Operator, AuditAction.DeviceDisabled, AuditResult.Success);

    private static X509Certificate2 Certificate(LabAuthority authority)
    {
        using var key = World.NewKey();
        using var issued = X509CertificateLoader.LoadCertificate(
            authority.Issue(World.Request(key, "CN=localhost", "localhost")).Certificate);
        using var joined = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
    }

    private Task<int> Record() => _store.ChangeAsync(
        s =>
        {
            s.Record(Entry);
            return 0;
        },
        Cancellation);

    private SyslogRun Run(SyslogOptions? syslog = null, SyslogSender? sender = null) => new(
        _store, TimeProvider.System, NullLogger<SyslogRun>.Instance, sender ?? (syslog ?? Options).CreateSender());
}

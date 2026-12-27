//===============================================================================================================
// Name        : RevocationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the revocation after a ban.
// Description : From the command to the CRL, with new attempts after each failure and after a restart.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.RevocationTests
//===============================================================================================================

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.API;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Revocation;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>From the ban command to the CRL, with a simulated authority. A real one is used in AdcsTests.</summary>
public sealed class RevocationTests : IAsyncDisposable
{
    private readonly Programs _programs = new();
    private readonly Clock _clock = new() { Now = DateTimeOffset.UtcNow };
    private readonly Revoker _revoker = new();
    private readonly ECDsa _key = World.NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        _key.Dispose();
        await _programs.DisposeAsync();
    }

    [Fact]
    public async Task Ban_refuses_the_device_at_once_then_its_certificate_is_revoked()
    {
        await File.WriteAllBytesAsync(_programs.In("lab.crl"), _programs.Authority.Crl(1), Cancellation);
        await _programs.Import(Programs.Inventory);
        _revoker.Error = "The authority is stopped.";
        _programs.Revoker = _revoker;
        await _programs.StartControl(_programs.In("lab.crl"));
        var address = await _programs.StartGateway();
        using var client = _programs.Client(address);
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", World.Request(_key), await _programs.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var identity = await _programs.Identity(_key);
        using var renewing = _programs.Client(address, identity);
        using var newKey = World.NewKey();
        var code = await _programs.Open();

        var (exit, output, error) = await Programs.Command("ban", _programs.Database, "sw-lab-01", "stolen");
        Assert.True(exit == 0, error);
        Assert.Contains("Certificates to revoke: 1.", output, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, await Programs.Renew(renewing, World.Request(newKey)));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await client.SendAsync(Programs.Post("simpleenroll", World.Request(newKey), code), Cancellation)).StatusCode);

        // The program does it alone, even while devices are refused.
        for (var attempt = 0; _revoker.Calls.IsEmpty && attempt < 150; attempt++)
        {
            await Task.Delay(100, Cancellation);
        }

        Assert.Equal(identity.RawData, Assert.Single(_revoker.Calls));
    }

    [Fact]
    public async Task Failed_revocation_is_tried_again_later_and_later_even_after_a_restart()
    {
        var certificate = await BannedCertificate();
        _revoker.Error = "The authority is stopped.";
        var expected = 0;
        foreach (var minutes in new[] { 1, 2, 4, 8, 16, 32, 60, 60 })
        {
            // A new object each time, as after a restart.
            await Run();
            Assert.Equal(++expected, _revoker.Calls.Count);
            _clock.Now += TimeSpan.FromMinutes(minutes) - TimeSpan.FromSeconds(1);
            await Run();
            Assert.Equal(expected, _revoker.Calls.Count);
            _clock.Now += TimeSpan.FromSeconds(1);
        }

        var record = await Record(certificate);
        Assert.Equal((CertificateState.Revoking, expected), (record.State, record.RevocationAttempts));
        Assert.Contains("NOT REVOKED, 8 attempts: The authority is stopped.", await Status(), StringComparison.Ordinal);

        _revoker.Error = null;
        await Run();
        record = await Record(certificate);
        Assert.Equal((CertificateState.Revoked, _clock.Now), (record.State, record.RevokedAt));
        Assert.Null(record.RevocationError);
        await Run();
        Assert.Equal(expected + 1, _revoker.Calls.Count);
    }

    [Fact]
    public async Task Revocation_is_only_complete_once_seen_in_a_verified_crl()
    {
        var certificate = await BannedCertificate();
        Assert.Contains("NOT REVOKED, waiting", await Status(), StringComparison.Ordinal);
        var lists = new RevocationLists(_clock);
        Assert.Null(lists.Update(_programs.Authority.Crl(1), _programs.Authority.Chain));
        await Run(lists);
        await Run(lists);
        Assert.Null((await Record(certificate)).PublishedAt);
        Assert.Contains("revoked, not seen in a CRL yet", await Status(), StringComparison.Ordinal);

        Assert.Null(lists.Update(_programs.Authority.Crl(2, certificate), _programs.Authority.Chain));
        await Run(lists);
        Assert.Equal(_clock.Now, (await Record(certificate)).PublishedAt);
        Assert.Contains("revoked, seen in the CRL", await Status(), StringComparison.Ordinal);
        Assert.Empty(await _programs.Read(s => s.ListUnfinishedRevocations(_clock.Now)));
    }

    [Fact]
    public async Task Crl_is_read_more_often_while_a_revocation_is_awaited()
    {
        await _programs.Import(Programs.Inventory);
        var file = _programs.In("lab.crl");
        await File.WriteAllBytesAsync(file, _programs.Authority.Crl(1), Cancellation);
        using var store = SqliteStore.Open(_programs.Database, _clock);
        using var refresh = new CrlRefresh(
            new() { Database = "", Channel = new() { Address = "" }, Crls = [file] }, store, new(_clock),
            new([file], canRevoke: true, canReadRecords: true), _clock, NullLogger<CrlRefresh>.Instance);
        Assert.True(await refresh.IsDueAsync(Cancellation));
        await refresh.RunOnceAsync(Cancellation);
        Assert.False(await refresh.IsDueAsync(Cancellation));
        _clock.Now += TimeSpan.FromMinutes(10);
        Assert.True(await refresh.IsDueAsync(Cancellation));

        await refresh.RunOnceAsync(Cancellation);
        await Add(CertificateState.Revoked);
        Assert.True(await refresh.IsDueAsync(Cancellation));

        File.Delete(file);
        await refresh.RunOnceAsync(Cancellation);
        Assert.True(await refresh.IsDueAsync(Cancellation));
    }

    [Fact]
    public async Task Delta_crl_is_read_after_the_complete_one_and_its_failure_refuses_nothing()
    {
        await _programs.Import(Programs.Inventory);
        var (file, delta) = (_programs.In("lab.crl"), _programs.In("lab+.crl"));
        var certificate = _programs.Authority.Issue(World.Request(_key)).Certificate;
        using var parsed = X509CertificateLoader.LoadCertificate(certificate);
        await File.WriteAllBytesAsync(file, _programs.Authority.Crl(1), Cancellation);
        await File.WriteAllBytesAsync(delta, _programs.Authority.DeltaCrl(2, 1, [certificate]), Cancellation);
        using var store = SqliteStore.Open(_programs.Database, _clock);
        var lists = new RevocationLists(_clock);
        var monitor = new AuthorityMonitor([file], canRevoke: true, canReadRecords: true, [delta]);
        using var refresh = new CrlRefresh(
            new() { Database = "", Channel = new() { Address = "" }, Crls = [file], DeltaCrls = [delta] }, store, lists,
            monitor, _clock, NullLogger<CrlRefresh>.Instance);
        await refresh.RunOnceAsync(Cancellation);
        Assert.Equal(RevocationAnswer.Revoked, lists.Check(parsed));
        Assert.Equal(
            [(file, false, CrlState.Valid), (delta, true, CrlState.Valid)],
            monitor.ListCrls(_clock.Now).Select(c => (c.Address, c.Delta, c.State)));

        // Read again soon, but the complete CRL still answers.
        File.Delete(delta);
        await refresh.RunOnceAsync(Cancellation);
        Assert.True(await refresh.IsDueAsync(Cancellation));
        Assert.Equal(
            [CrlState.Valid, CrlState.NotRefreshed], monitor.ListCrls(_clock.Now).Select(c => c.State));
        using var other = X509CertificateLoader.LoadCertificate(_programs.Authority.Issue(World.Request(_key)).Certificate);
        Assert.Equal(RevocationAnswer.Good, lists.Check(other));
    }

    [Fact]
    public async Task One_failure_does_not_stop_the_others()
    {
        var first = await BannedCertificate();
        var second = await Add(CertificateState.Withheld);
        var expired = await Add(CertificateState.Revoking, TimeSpan.FromMinutes(-1));
        var active = await Add(CertificateState.Active);
        _revoker.Throws = first;
        await Run();
        Assert.Equal(CertificateState.Revoking, (await Record(first)).State);
        Assert.Equal("Broken.", (await Record(first)).RevocationError);
        Assert.Equal(CertificateState.Revoked, (await Record(second)).State);
        Assert.Equal(CertificateState.Revoking, (await Record(expired)).State);
        Assert.Equal(CertificateState.Active, (await Record(active)).State);
        Assert.Equal(2, _revoker.Calls.Count);
    }

    [Fact]
    public async Task Without_an_authority_nothing_is_lost()
    {
        var certificate = await BannedCertificate();
        using (var store = SqliteStore.Open(_programs.Database, _clock))
        {
            using var run = new RevocationRun(
                store, new(_clock), _clock, NullLogger<RevocationRun>.Instance);
            await run.RunOnceAsync(Cancellation);
        }

        Assert.Equal(CertificateState.Revoking, (await Record(certificate)).State);
    }

    [Fact]
    public async Task Device_commands_change_its_state()
    {
        await _programs.Import(Programs.Inventory);
        Assert.Equal((0, "sw-lab-01: Disabled"), await Change("disable"));
        Assert.Equal(1, (await Change("reinstate")).Code);
        Assert.Equal((0, "sw-lab-01: Authorized"), await Change("enable"));
        Assert.Equal(2, (await Change("ban")).Code);
        Assert.Equal(2, (await Change("ban", " ")).Code);
        Assert.Equal(0, (await Change("ban", "stolen")).Code);
        Assert.StartsWith("sw-lab-01: Banned (stolen)", await Status(), StringComparison.Ordinal);
        Assert.Equal(1, (await Change("enable")).Code);
        Assert.Equal((0, "sw-lab-01: Authorized, new enrollment required"), await Change("reinstate"));
        Assert.StartsWith("sw-lab-01: Authorized, new enrollment required", await Status(), StringComparison.Ordinal);
        Assert.Equal(1, (await Programs.Command("status", _programs.Database, "unknown")).Code);
    }

    private async Task<(int Code, string Output)> Change(string command, params string[] reason)
    {
        var (code, output, _) = await Programs.Command([command, _programs.Database, "sw-lab-01", .. reason]);
        return (code, output.Trim());
    }

    private async Task<string> Status() => (await Change("status")).Output;

    private async Task<byte[]> BannedCertificate()
    {
        await _programs.Import(Programs.Inventory);
        var certificate = await Add(CertificateState.Active);
        Assert.Equal(0, (await Change("ban", "stolen")).Code);
        return certificate;
    }

    private async Task<byte[]> Add(CertificateState state, TimeSpan? remaining = null)
    {
        using var key = World.NewKey();
        var der = _programs.Authority.Issue(World.Request(key)).Certificate;
        var thumbprint = Convert.ToHexString(SHA256.HashData(der));
        await _programs.Read(s =>
        {
            s.Save(new CertificateRecord(
                thumbprint, der, s.FindDevice("sw-lab-01")!.Id, "web", thumbprint, _clock.Now.AddDays(-1),
                _clock.Now + (remaining ?? TimeSpan.FromDays(100)), state));
            return true;
        });
        return der;
    }

    private Task<CertificateRecord> Record(byte[] certificate) =>
        _programs.Read(s => s.FindCertificate(Convert.ToHexString(SHA256.HashData(certificate)))!);

    private async Task Run(RevocationLists? lists = null)
    {
        using var store = SqliteStore.Open(_programs.Database, _clock);
        using var run = new RevocationRun(
            store, lists ?? new(_clock), _clock, NullLogger<RevocationRun>.Instance, _revoker);
        await run.RunOnceAsync(Cancellation);
    }

    private sealed class Revoker : ICertificateRevoker
    {
        public ConcurrentQueue<byte[]> Calls { get; } = [];

        public string? Error { get; set; }

        public byte[]? Throws { get; set; }

        public Task<string?> RevokeAsync(byte[] certificate, CancellationToken cancellationToken)
        {
            Calls.Enqueue(certificate);
            return Throws?.SequenceEqual(certificate) == true
                ? throw new InvalidOperationException("Broken.")
                : Task.FromResult(Error);
        }
    }
}

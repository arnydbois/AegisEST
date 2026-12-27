//===============================================================================================================
// Name        : AuthorityStatusTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the state of the authority.
// Description : CRLs and comparison with the records, after successes and failures.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AuthorityStatusTests
//===============================================================================================================

using AegisEST.API;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Revocation;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>What AegisEST knows of the authority and its CRLs.</summary>
public sealed class AuthorityStatusTests : IAsyncDisposable
{
    private readonly Programs _programs = new();
    private readonly Clock _clock = new() { Now = DateTimeOffset.UtcNow };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string CrlFile => _programs.In("lab.crl");

    private AuthorityMonitor Monitor { get => field ??= new([CrlFile], canRevoke: true, canReadRecords: true); }

    private CrlStatus Crl => Assert.Single(Monitor.ListCrls(_clock.Now));

    public ValueTask DisposeAsync() => _programs.DisposeAsync();

    [Fact]
    public async Task Crl_stays_in_use_until_it_expires_when_it_cannot_be_read_again()
    {
        await _programs.Import(Programs.Inventory);
        using var store = SqliteStore.Open(_programs.Database, _clock);
        using var refresh = new CrlRefresh(
            new() { Database = "", Channel = new() { Address = "" }, Crls = [CrlFile] }, store, new(_clock), Monitor,
            _clock, NullLogger<CrlRefresh>.Instance);
        Assert.Equal(new(CrlFile, false, CrlState.NotReadYet, null, null, null, null, null), Crl);

        await refresh.RunOnceAsync(Cancellation);
        Assert.Equal((CrlState.Unavailable, null, null), (Crl.State, Crl.VerifiedAt, Crl.NextUpdate));
        Assert.NotNull(Crl.Problem);

        await File.WriteAllBytesAsync(CrlFile, _programs.Authority.Crl(1), Cancellation);
        await refresh.RunOnceAsync(Cancellation);
        var read = Crl;
        Assert.Equal((CrlState.Valid, _clock.Now, null), (read.State, read.VerifiedAt, read.Problem));
        Assert.StartsWith("CN=Lab issuing authority", read.Authority, StringComparison.Ordinal);
        Assert.True(read.ThisUpdate <= _clock.Now && read.NextUpdate > _clock.Now);

        // Not signed by an accepted authority, then not readable at all.
        using var other = new LabAuthority(_clock);
        await File.WriteAllBytesAsync(CrlFile, other.Crl(2), Cancellation);
        _clock.Now += TimeSpan.FromMinutes(1);
        await refresh.RunOnceAsync(Cancellation);
        Assert.Equal(read with { State = CrlState.NotRefreshed, Problem = "It is not signed by an accepted authority." }, Crl);
        File.Delete(CrlFile);
        await refresh.RunOnceAsync(Cancellation);
        Assert.Equal(read with { State = CrlState.NotRefreshed, Problem = Crl.Problem }, Crl);

        _clock.Now = read.NextUpdate!.Value;
        Assert.Equal(CrlState.Unavailable, Crl.State);
    }

    [Fact]
    public async Task Comparison_with_the_records_is_only_repaired_by_a_complete_one()
    {
        await _programs.Import(Programs.Inventory);
        using var store = SqliteStore.Open(_programs.Database, _clock);
        var reader = new Reader();
        using var run = new RecordsRun(
            new() { Database = "", Channel = new() { Address = "" } }, store,
            new(store, new RevocationLists(_clock), _clock, new()), Monitor, _clock, NullLogger<RecordsRun>.Instance, reader);
        Assert.Equal(new(null, null), Monitor.Records);

        await run.RunOnceAsync(Cancellation);
        var first = _clock.Now;
        Assert.Equal(new(first, null), Monitor.Records);

        reader.Broken = true;
        _clock.Now += TimeSpan.FromMinutes(10);
        await Assert.ThrowsAsync<InvalidOperationException>(() => run.RunOnceAsync(Cancellation));
        Assert.Equal(new(first, "The authority is stopped."), Monitor.Records);

        // Nothing was compared this time: this is not a success.
        reader.Broken = false;
        _clock.Now += TimeSpan.FromMinutes(1);
        await run.RunOnceAsync(Cancellation);
        Assert.Equal(new(first, "The authority is stopped."), Monitor.Records);
        _clock.Now += TimeSpan.FromMinutes(10);
        await run.RunOnceAsync(Cancellation);
        Assert.Equal(new(_clock.Now, null), Monitor.Records);
    }

    [Fact]
    public async Task Restored_database_can_resume_once_every_record_was_read()
    {
        await _programs.Import(Programs.Inventory);
        using var store = SqliteStore.Open(_programs.Database, _clock);
        var reader = new Reader();
        using var run = new RecordsRun(
            new() { Database = "", Channel = new() { Address = "" } }, store,
            new(store, new RevocationLists(_clock), _clock, new()), Monitor, _clock, NullLogger<RecordsRun>.Instance, reader);
        await run.RunOnceAsync(Cancellation);

        // The program had already read everything, but before the restore was declared.
        await store.ChangeAsync(s => s.DeclareRestored(new(AuditAuthorKind.Service), _clock.Now), Cancellation);
        reader.Broken = true;
        _clock.Now += TimeSpan.FromMinutes(10);
        await Assert.ThrowsAsync<InvalidOperationException>(() => run.RunOnceAsync(Cancellation));
        Assert.Equal(RestoreState.RecordsNotRead, await Restore());

        // A second restore during the reading starts everything again.
        (reader.Broken, reader.Since) = (false, _clock.Now);
        reader.Reading = () => store.ChangeAsync(
            s => s.DeclareRestored(new(AuditAuthorKind.Service), _clock.Now.AddMinutes(1)), Cancellation);
        _clock.Now += TimeSpan.FromMinutes(10);
        await run.RunOnceAsync(Cancellation);
        Assert.Equal(RestoreState.RecordsNotRead, await Restore());

        reader.Reading = null;
        _clock.Now += TimeSpan.FromMinutes(10);
        await run.RunOnceAsync(Cancellation);
        Assert.Null(reader.Since);
        Assert.Equal(RestoreState.RecordsRead, await Restore());

        // Only an administrator resumes. The next readings are partial again.
        _clock.Now += TimeSpan.FromMinutes(10);
        await run.RunOnceAsync(Cancellation);
        Assert.NotNull(reader.Since);
        Assert.Equal(RestoreState.RecordsRead, await Restore());

        async Task<RestoreState?> Restore() =>
            (await store.ChangeAsync(s => s.FindIssuanceStop(), Cancellation))?.Restore;
    }

    [Fact]
    public void Records_are_absent_without_an_authority() =>
        Assert.Null(new AuthorityMonitor([], canRevoke: false, canReadRecords: false).Records);

    private sealed class Reader : IAuthorityReader
    {
        public bool Broken { get; set; }

        public DateTimeOffset? Since { get; set; }

        public Func<Task>? Reading { get; set; }

        public Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(
            DateTimeOffset since, CancellationToken cancellationToken) => List();

        public async Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(
            DateTimeOffset? since, CancellationToken cancellationToken)
        {
            Since = since;
            await (Reading?.Invoke() ?? Task.CompletedTask);
            return await List();
        }

        public Task<AuthorityOutcome> ReadAsync(AuthorityRequestId request, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        private Task<IReadOnlyList<AuthorityRecord>> List() => Broken
            ? throw new InvalidOperationException("The authority is stopped.")
            : Task.FromResult<IReadOnlyList<AuthorityRecord>>([]);
    }
}

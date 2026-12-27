//===============================================================================================================
// Name        : IssuanceTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the emergency stop.
// Description : What is refused during a stop, and what still works.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.IssuanceTests
//===============================================================================================================

using System.Security.Cryptography;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;

namespace AegisEST.Tests.Unit;

/// <summary>Emergency stop of the issuance.</summary>
public sealed class IssuanceTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();
    private readonly ECDsa _newKey = World.NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private IEnumerable<AuditEntry> Changes => _world.Store.Current.Events
        .Where(e => e.Action is AuditAction.IssuanceStopped or AuditAction.IssuanceResumed);

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
        _newKey.Dispose();
    }

    [Fact]
    public async Task Stop_refuses_enrollments_without_using_the_code()
    {
        var code = await _world.Open();
        await Stop();
        var decision = await _world.BeginEnroll(code, World.Request(_key));
        Expect.Refused(RefusalReason.IssuanceStopped, decision);
        var refusal = Assert.IsType<EnrollmentDecision.Refused>(decision).Refusal;
        Assert.Equal((503, "The service is temporarily unavailable. Try again later."), (refusal.StatusCode, refusal.ClientMessage));
        Assert.NotNull(refusal.RetryAfter);
        Assert.Empty(_world.Store.Current.Enrollments);

        // Someone without a code learns nothing about the stop.
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll("wrong", World.Request(_key)));

        await Resume();
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact]
    public async Task Stop_refuses_renewals_and_repeated_requests()
    {
        var certificate = await _world.Enroll(_key);
        await Stop();
        Expect.Refused(RefusalReason.IssuanceStopped, await _world.BeginRenew(certificate, World.Request(_newKey)));
        await Resume();
        var decision = await _world.BeginRenew(certificate, World.Request(_newKey));
        await Stop();
        Expect.Refused(RefusalReason.IssuanceStopped, await _world.BeginRenew(certificate, World.Request(_newKey)));

        // The authority already had this one.
        Assert.IsType<DeliveryDecision.Release>(await _world.Submit(decision, World.Request(_newKey)));
    }

    [Fact]
    public async Task Device_can_be_banned_during_a_stop()
    {
        var certificate = await _world.Enroll(_key);
        await Stop();
        Assert.Equal(1, await _world.Store.TransactAsync(
            s => DeviceLifecycle.Ban(s, _world.Device.Id, "stolen", World.Operator, _world.Clock.Now), Cancellation));
        Assert.Equal(CertificateState.Revoking, _world.Record(certificate).State);
    }

    [Fact]
    public async Task First_stop_is_kept_and_each_change_is_recorded_once()
    {
        var first = await Stop();
        Assert.Equal(new("suspected intrusion", World.Operator.Name, _world.Clock.Now), first);
        _world.Clock.Now += TimeSpan.FromMinutes(5);
        Assert.Equal(first, await Stop("again"));
        Assert.Equal(first, await _world.Store.TransactAsync(s => s.FindIssuanceStop(), Cancellation));
        Assert.True(await Resume());
        Assert.False(await Resume());
        Assert.Null(await _world.Store.TransactAsync(s => s.FindIssuanceStop(), Cancellation));
        Assert.Equal(
            [
                new(first.At, World.Operator, AuditAction.IssuanceStopped, AuditResult.Success) { Detail = "suspected intrusion" },
                new AuditEntry(_world.Clock.Now, World.Operator, AuditAction.IssuanceResumed, AuditResult.Success),
            ],
            Changes);
        await Assert.ThrowsAsync<ArgumentException>(() => Stop(" "));
    }

    [Fact]
    public async Task Restored_database_waits_for_the_records_of_the_authority()
    {
        var stop = new IssuanceStop("Restored.", null, _world.Clock.Now) { Restore = RestoreState.RecordsNotRead };
        await Save(stop);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Resume());
        Assert.Equal(stop, await Stop());
        Assert.Empty(Changes);

        await Save(stop with { Restore = RestoreState.RecordsRead });
        Assert.True(await Resume());
        Assert.Null(Assert.Single(Changes).Detail);

        // The authority may no longer exist. The log keeps the trace of this choice.
        await Save(stop);
        Assert.True(await Resume(withoutRecords: true));
        Assert.Equal("The records of the authority were not read after the restore.", Changes.Last().Detail);
        await Stop();
        Assert.True(await Resume(withoutRecords: true));
        Assert.Null(Changes.Last().Detail);
    }

    private Task<int> Save(IssuanceStop stop) => _world.Store.TransactAsync(
        s =>
        {
            s.SaveIssuanceStop(stop);
            return 0;
        },
        Cancellation);

    private Task<IssuanceStop> Stop(string reason = "suspected intrusion") => _world.Store.TransactAsync(
        s => IssuanceControl.Stop(s, reason, World.Operator, _world.Clock.Now), Cancellation);

    private Task<bool> Resume(bool withoutRecords = false) => _world.Store.TransactAsync(
        s => IssuanceControl.Resume(s, World.Operator, _world.Clock.Now, withoutRecords), Cancellation);
}

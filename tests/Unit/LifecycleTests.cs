//===============================================================================================================
// Name        : LifecycleTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the life of the devices.
// Description : Bans, reinstatements and disabled devices, and their effect on codes and certificates.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.LifecycleTests
//===============================================================================================================

using System.Security.Cryptography;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;

namespace AegisEST.Tests.Unit;

/// <summary>Bans, reinstatements and disabled devices. Also run on the real database.</summary>
public sealed class LifecycleTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Fact]
    public async Task Banned_device_is_refused_and_all_its_certificates_are_to_be_revoked()
    {
        var first = await _world.Enroll(_key);
        using var newKey = World.NewKey();
        var second = await _world.Enroll(newKey);
        using var otherKey = World.NewKey();
        var other = await OtherCertificate(otherKey);
        Assert.Equal(CertificateState.Replaced, _world.Record(first).State);

        Assert.Equal(2, await Ban());
        Assert.Equal(CertificateState.Revoking, _world.Record(first).State);
        Assert.Equal(CertificateState.Revoking, _world.Record(second).State);
        Assert.Equal(CertificateState.Active, _world.Record(other).State);
        Assert.Equal(
            (DeviceState.Banned, "stolen"),
            (_world.Store.Current.Devices[_world.Device.Id].State, _world.Store.Current.Devices[_world.Device.Id].StateReason));
        Expect.Refused(
            RefusalReason.CertificateNotAccepted, await _world.BeginRenew(second, World.Request(otherKey)));

        // Repeated, it does not lose what was already done.
        _world.SetState(first, CertificateState.Revoked);
        Assert.Equal(1, await Ban());
        Assert.Equal(CertificateState.Revoked, _world.Record(first).State);
    }

    [Fact]
    public async Task Expired_certificate_is_not_revoked()
    {
        var certificate = await _world.Enroll(_key);
        _world.Clock.Now += TimeSpan.FromDays(800);
        Assert.Equal(0, await Ban());
        Assert.Equal(CertificateState.Active, _world.Record(certificate).State);
    }

    [Fact]
    public async Task Code_given_before_a_ban_is_useless_after_reinstatement()
    {
        var code = await _world.Open();
        await Ban();
        await Change(DeviceLifecycle.Reinstate);
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(_key)));

        // A new code works, and ends the obligation to enroll.
        Assert.True(_world.Store.Current.Devices[_world.Device.Id].EnrollmentRequired);
        await _world.Enroll(_key);
        Assert.False(_world.Store.Current.Devices[_world.Device.Id].EnrollmentRequired);
    }

    [Fact]
    public async Task Certificate_issued_during_a_ban_is_withheld_even_after_reinstatement()
    {
        var request = World.Request(_key);
        var decision = await _world.BeginEnroll(await _world.Open(), request);
        await Ban();
        await Change(DeviceLifecycle.Reinstate);
        Expect.Refused(RefusalReason.CertificateWithheld, await _world.Submit(decision, request));
        Assert.Equal(CertificateState.Withheld, Assert.Single(_world.Store.Current.Certificates.Values).State);
    }

    [Fact]
    public async Task Disabled_device_keeps_its_certificates()
    {
        var certificate = await _world.Enroll(_key);
        using var newKey = World.NewKey();
        await Change(DeviceLifecycle.Disable);
        Expect.Refused(RefusalReason.DeviceNotAuthorized, await _world.BeginRenew(certificate, World.Request(newKey)));
        await Change(DeviceLifecycle.Enable);
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginRenew(certificate, World.Request(newKey)));
    }

    [Fact]
    public async Task Only_a_reinstatement_lifts_a_ban()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => Change(DeviceLifecycle.Reinstate));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Change(DeviceLifecycle.Enable));
        await Ban();
        await Assert.ThrowsAsync<InvalidOperationException>(() => Change(DeviceLifecycle.Enable));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Change(DeviceLifecycle.Disable));
        Assert.Equal(DeviceState.Banned, _world.Store.Current.Devices[_world.Device.Id].State);
    }

    private Task<int> Ban() => _world.Store.TransactAsync(
        s => DeviceLifecycle.Ban(s, _world.Device.Id, "stolen", World.Operator, _world.Clock.Now), TestContext.Current.CancellationToken);

    private Task<bool> Change(Action<IEnrollmentSession, Guid, AuditAuthor, DateTimeOffset> change) => _world.Store.TransactAsync(
        s =>
        {
            change(s, _world.Device.Id, World.Operator, _world.Clock.Now);
            return true;
        },
        TestContext.Current.CancellationToken);

    private Task<byte[]> OtherCertificate(ECDsa key) => _world.Enroll(key, _world.OtherDevice);
}

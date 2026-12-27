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
    public async Task Linked_certificate_is_revoked_by_a_ban_but_never_renews()
    {
        var outside = _world.Authority.Issue(World.Request(_key)).Certificate;
        Assert.True(await Link(outside, _world.Device));
        var record = _world.Record(outside);
        Assert.Equal((CertificateState.Linked, ""), (record.State, record.Profile));
        var entry = _world.Store.Current.Events[^1];
        Assert.Equal(
            (AuditAction.CertificateLinked, AuditResult.Success, World.Operator, _world.Device.Name, "Request 20"),
            (entry.Action, entry.Result, entry.Author, entry.Device, entry.Detail));
        Assert.NotNull(entry.SerialNumber);

        // It was issued without the checks of AegisEST, so it proves nothing here.
        using var newKey = World.NewKey();
        Expect.Refused(
            RefusalReason.CertificateNotAccepted, await _world.BeginRenew(outside, World.Request(newKey)));

        Assert.Equal(1, await Ban());
        Assert.Equal(CertificateState.Revoking, _world.Record(outside).State);
    }

    [Fact]
    public async Task Certificate_linked_to_a_banned_device_is_to_be_revoked_at_once()
    {
        await Ban();
        var outside = _world.Authority.Issue(World.Request(_key)).Certificate;
        Assert.True(await Link(outside, _world.Device));
        Assert.Equal(CertificateState.Revoking, _world.Record(outside).State);
    }

    [Fact]
    public async Task Known_certificate_or_key_is_not_linked_again()
    {
        var known = await _world.Enroll(_key);
        var events = _world.Store.Current.Events.Count;
        Assert.False(await Link(known, _world.Device));

        // The same key in another certificate would belong to two devices.
        var sameKey = _world.Authority.Issue(World.Request(_key)).Certificate;
        Assert.False(await Link(sameKey, _world.OtherDevice));
        Assert.Equal(CertificateState.Active, _world.Record(known).State);
        Assert.Equal(events, _world.Store.Current.Events.Count);
        Assert.True(await Link(sameKey, _world.Device));
    }

    [Fact]
    public async Task Age_of_the_key_of_a_linked_certificate_starts_with_the_certificate()
    {
        var outside = _world.Authority.Issue(World.Request(_key)).Certificate;
        _world.Clock.Now += TimeSpan.FromDays(30);
        Assert.True(await Link(outside, _world.Device));
        var record = _world.Record(outside);
        Assert.Equal(
            new DeviceKey(record.PublicKeyHash, _world.Device.Id, record.NotBefore),
            _world.Store.Current.Keys[record.PublicKeyHash]);

        // Known from now on, the key follows the rule of the profile, which refuses to use one twice.
        Expect.Refused(
            RefusalReason.KeyNotAccepted, await _world.BeginEnroll(await _world.Open(), World.Request(_key)));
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

    private Task<bool> Link(byte[] certificate, Device device) => _world.Store.TransactAsync(
        s => DeviceLifecycle.Link(s, device.Id, certificate, "Request 20", World.Operator, _world.Clock.Now),
        TestContext.Current.CancellationToken);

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

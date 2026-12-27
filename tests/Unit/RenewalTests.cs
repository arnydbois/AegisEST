//===============================================================================================================
// Name        : RenewalTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the renewal with a certificate.
// Description : Accepted and refused certificates, CRL, names, reuse of the key, lost responses and late
//               renewals.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.RenewalTests
//===============================================================================================================

using System.Security.Cryptography;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Tests.Unit;

/// <summary>
/// Renewal with the current certificate, and search for late renewals. Also run on the real database.
/// </summary>
public sealed class RenewalTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();
    private readonly ECDsa _newKey = World.NewKey();

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
        _newKey.Dispose();
    }

    [Fact]
    public async Task Certificate_authenticates_its_own_renewal()
    {
        var current = await Enrolled();
        var renewed = await Renew(current, _newKey);
        Assert.Equal(CertificateState.Active, _world.Record(renewed).State);
        Assert.Equal(CertificateState.Replaced, _world.Record(current).State);

        // The device may not have installed the new certificate: the old one can still renew.
        using var third = World.NewKey();
        await Renew(current, third);
    }

    [Fact]
    public async Task Certificate_is_required_and_a_code_does_not_replace_it()
    {
        await Enrolled();
        Expect.Refused(RefusalReason.CertificateMissing, await _world.BeginRenew(null, World.Request(_newKey)));
    }

    [Fact]
    public async Task Unknown_or_altered_certificate_is_refused()
    {
        await Enrolled();
        var unknown = _world.Authority.Issue(World.Request(_key)).Certificate;
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew(unknown, World.Request(_newKey)));
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew([1, 2], World.Request(_newKey)));
    }

    [Theory]
    [InlineData(CertificateState.Revoking)]
    [InlineData(CertificateState.Revoked)]
    [InlineData(CertificateState.Withheld)]
    public async Task Certificate_in_a_refused_state_cannot_renew(CertificateState state)
    {
        var current = await Enrolled();
        _world.SetState(current, state);
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Theory]
    [InlineData(RevocationAnswer.Revoked, RefusalReason.CertificateNotAccepted)]
    [InlineData(RevocationAnswer.Unknown, RefusalReason.RevocationUnknown)]
    public async Task CRL_decides_and_its_absence_refuses(RevocationAnswer answer, RefusalReason reason)
    {
        var current = await Enrolled();
        _world.Revocation.Answer = answer;
        Expect.Refused(reason, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Expired_certificate_cannot_renew()
    {
        var current = await Enrolled();
        _world.Clock.Now = _world.Record(current).NotAfter.AddSeconds(1);
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Certificate_of_an_authority_that_is_no_longer_accepted_cannot_renew()
    {
        var current = await Enrolled();
        using var other = new LabAuthority(_world.Clock);
        _world.Set((CertificateProfile p) => p with { Authorities = other.Chain });
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Certificate_of_another_profile_cannot_renew()
    {
        var current = await Enrolled();
        _world.Label = "dot1x";
        Expect.Refused(RefusalReason.CertificateNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Blocked_device_cannot_renew()
    {
        var current = await Enrolled();
        _world.Set((Device d) => d with { State = DeviceState.Disabled });
        Expect.Refused(RefusalReason.DeviceNotAuthorized, await _world.BeginRenew(current, World.Request(_newKey)));
        _world.Set((Device d) => d with { State = DeviceState.Authorized });
        _world.Set((DeviceProfile p) => p with { RenewalAllowed = false });
        Expect.Refused(RefusalReason.RenewalNotAllowed, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Reinstated_device_must_enroll_before_it_can_renew()
    {
        var current = await Enrolled();
        _world.Set((Device d) => d with { EnrollmentRequired = true });
        Expect.Refused(RefusalReason.EnrollmentRequired, await _world.BeginRenew(current, World.Request(_newKey)));

        var enrolled = await _world.Enroll(_newKey);
        using var third = World.NewKey();
        await Renew(enrolled, third);
    }

    [Fact]
    public async Task Device_banned_and_reinstated_during_a_renewal_receives_nothing()
    {
        var current = await Enrolled();
        var request = World.Request(_newKey);
        var decision = await _world.BeginRenew(current, request);
        _world.Set((Device d) => d with { EnrollmentRequired = true });
        Expect.Refused(RefusalReason.EnrollmentRequired, await _world.Submit(decision, request));
    }

    [Fact, Trait("Requirement", "E-05")]
    public async Task E05_other_names_are_refused_even_if_the_inventory_allows_them()
    {
        var current = await Enrolled();
        const string Other = "CN=new-name.example.com";
        _world.Set((DeviceProfile p) => p with
        {
            Subjects = [.. p.Subjects, new System.Security.Cryptography.X509Certificates.X500DistinguishedName(Other).RawData],
        });
        Expect.Refused(
            RefusalReason.NamesNotAccepted, await _world.BeginRenew(current, World.Request(_newKey, Other)));
    }

    [Fact]
    public async Task Names_removed_from_the_inventory_are_refused()
    {
        var current = await Enrolled();
        _world.Set((DeviceProfile p) => p with { AlternativeNames = [] });
        Expect.Refused(RefusalReason.NamesNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact, Trait("Requirement", "E-07")]
    public async Task E07_same_key_is_refused_by_default()
    {
        var current = await Enrolled();
        Expect.Refused(RefusalReason.KeyNotAccepted, await _world.BeginRenew(current, World.Request(_key)));
    }

    [Fact, Trait("Requirement", "E-07")]
    public async Task E07_same_key_is_accepted_until_its_maximum_age()
    {
        _world.Set((CertificateProfile p) => p with
        {
            KeyReuse = KeyReuse.AllowedUntilAge,
            MaximumKeyAge = TimeSpan.FromDays(800),
        });
        var first = await Enrolled();
        _world.Clock.Now += TimeSpan.FromDays(500);
        var second = await Renew(first, _key);
        _world.Clock.Now += TimeSpan.FromDays(300);

        // The age counts from the first certificate, not from the last one.
        Expect.Refused(RefusalReason.KeyNotAccepted, await _world.BeginRenew(second, World.Request(_key)));
        await Renew(second, _newKey);
    }

    [Fact]
    public async Task Former_or_revoked_key_is_refused_even_when_reuse_is_allowed()
    {
        _world.Set((CertificateProfile p) => p with { KeyReuse = KeyReuse.AllowedUntilAge });
        var first = await Enrolled();
        var second = await Renew(first, _newKey);
        Expect.Refused(RefusalReason.KeyNotAccepted, await _world.BeginRenew(second, World.Request(_key)));

        _world.SetState(second, CertificateState.Revoked);
        Expect.Refused(
            RefusalReason.KeyNotAccepted, await _world.BeginEnroll(await _world.Open(), World.Request(_newKey)));
    }

    [Fact]
    public async Task Lost_renewal_response_is_answered_with_the_same_certificate()
    {
        var current = await Enrolled();
        var renewed = await Renew(current, _newKey);
        var again = await _world.BeginRenew(current, World.Request(_newKey));
        Assert.Equal(renewed, Assert.IsType<EnrollmentDecision.AlreadyIssued>(again).Certificate);

        _world.Clock.Now += TimeSpan.FromMinutes(10);
        Expect.Refused(RefusalReason.KeyNotAccepted, await _world.BeginRenew(current, World.Request(_newKey)));
    }

    [Fact]
    public async Task Late_renewals_are_found_from_dates_alone()
    {
        var old = await Enrolled();
        _world.Clock.Now += TimeSpan.FromDays(1);
        var current = await Renew(old, _newKey);
        var start = _world.Record(current).NotBefore;
        IReadOnlyList<CertificateRecord> Late(double days) =>
            RenewalMonitor.FindLate(_world.Store.Current.Certificates.Values, start.AddDays(days));

        // 80% of 730 days is 584 days. The replaced certificate never counts.
        Assert.Empty(Late(583.9));
        Assert.Equal(_world.Record(current).Thumbprint, Assert.Single(Late(584)).Thumbprint);
        Assert.Equal(_world.Record(current).Thumbprint, Assert.Single(Late(900)).Thumbprint);
    }

    [Fact]
    public async Task Late_renewals_start_with_the_closest_expiry()
    {
        var first = _world.Record(await Enrolled());
        var second = first with { Thumbprint = "2", NotAfter = first.NotAfter.AddDays(-1) };
        Assert.Equal([second, first], RenewalMonitor.FindLate([first, second], first.NotAfter));
    }

    private Task<byte[]> Enrolled() => _world.Enroll(_key);

    private async Task<byte[]> Renew(byte[] current, ECDsa key)
    {
        var request = World.Request(key);
        var delivery = await _world.Submit(await _world.BeginRenew(current, request), request);
        return Assert.IsType<DeliveryDecision.Release>(delivery).Certificate;
    }
}

//===============================================================================================================
// Name        : EnrollmentTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the enrollment with a code.
// Description : Codes, names, keys, limits, repeated and pending requests, and certificates that do not match
//               their approval.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.EnrollmentTests
//===============================================================================================================

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Security;

namespace AegisEST.Tests.Unit;

/// <summary>Enrollment with a code, from the first request to the certificate. Also run on the real database.</summary>
public sealed class EnrollmentTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Fact]
    public async Task Code_delivers_one_certificate_and_is_consumed()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        var delivery = await _world.Submit(await _world.BeginEnroll(code, request), request);

        var certificate = Assert.IsType<DeliveryDecision.Release>(delivery).Certificate;
        Assert.Equal(CertificateState.Active, _world.Record(certificate).State);
        Assert.Equal(EnrollmentCodeState.Consumed, Assert.Single(_world.Store.Current.Codes.Values).State);
        Assert.Empty(_world.Store.Current.Alerts);

        using var second = World.NewKey();
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(second)));
    }

    [Fact]
    public async Task Stored_data_never_contains_the_code()
    {
        var code = await _world.Open();
        Assert.Equal(32, code.Length);
        Assert.NotEqual(code, await _world.Open(_world.OtherDevice));
        var stored = _world.Store.Current.Codes.Values.First(c => c.DeviceId == _world.Device.Id);
        Assert.True(stored.Matches(code));
        Assert.DoesNotContain(code, stored.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(code, Convert.ToHexString(stored.Hash), StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("s3cret", new EnrollmentAttempt(
            EstOperation.SimpleEnroll, null, [], _world.Source, ChannelBindingResult.NotProvided)
        { Credentials = new("sw", "s3cret") }.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_and_wrong_credentials_are_refused()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        Expect.Refused(RefusalReason.CredentialsMissing, await _world.Service.BeginAsync(
            new(EstOperation.SimpleEnroll, null, request, _world.Source, ChannelBindingResult.NotProvided), TestContext.Current.CancellationToken));
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll("wrong", request));
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, request, "unknown"));
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, request, "sw-lab-02"));
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, request, "SW-LAB-01"));
    }

    [Fact]
    public async Task Code_is_limited_to_its_profile()
    {
        var code = await _world.Open();
        _world.Label = "dot1x";
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(_key)));
        _world.Label = "other";
        Expect.Refused(RefusalReason.UnknownLabel, await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact]
    public async Task Code_expires()
    {
        var code = await _world.Open();
        _world.Clock.Now += TimeSpan.FromHours(24);
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact]
    public async Task New_code_cancels_the_previous_one()
    {
        var first = await _world.Open();
        var second = await _world.Open();
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(first, World.Request(_key)));
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(second, World.Request(_key)));
    }

    [Theory]
    [InlineData(DeviceState.Disabled)]
    [InlineData(DeviceState.Banned)]
    public async Task Blocked_device_is_refused_even_with_a_good_code(DeviceState state)
    {
        var code = await _world.Open();
        _world.Set((Device d) => d with { State = state });
        Expect.Refused(RefusalReason.DeviceNotAuthorized, await _world.BeginEnroll(code, World.Request(_key)));
        Assert.Null(await _world.Service.OpenEnrollmentAsync(
            _world.Device.Id, World.Profile, World.Operator, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Refused_RSA_request_leaves_the_code_usable()
    {
        // Seen on a real switch: it sends an RSA request first, then a P-384 one, with the same code.
        var code = await _world.Open();
        using var rsa = RSA.Create(2048);
        Expect.Refused(RefusalReason.PolicyViolation, await _world.BeginEnroll(code, World.Request(rsa)));
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact]
    public async Task Unreadable_requests_are_refused()
    {
        var code = await _world.Open();
        Expect.Refused(RefusalReason.MalformedRequest, await _world.BeginEnroll(code, [1, 2, 3]));
        var altered = World.Request(_key);
        altered[^1] ^= 1;
        Expect.Refused(RefusalReason.InvalidSignature, await _world.BeginEnroll(code, altered));
    }

    [Theory]
    [InlineData(ChannelBindingResult.Mismatch)]
    [InlineData(ChannelBindingResult.NotVerifiable)]
    [InlineData(ChannelBindingResult.Missing)]
    public async Task Channel_binding_failure_is_refused(ChannelBindingResult result) => Expect.Refused(
        RefusalReason.ChannelBinding,
        await _world.BeginEnroll(await _world.Open(), World.Request(_key), binding: result));

    [Fact]
    public async Task Required_channel_binding_must_be_verified()
    {
        _world.Set((CertificateProfile p) => p with { ChannelBindingRequired = true });
        var code = await _world.Open();
        Expect.Refused(RefusalReason.ChannelBinding, await _world.BeginEnroll(code, World.Request(_key)));
        Assert.IsType<EnrollmentDecision.Approved>(
            await _world.BeginEnroll(code, World.Request(_key), binding: ChannelBindingResult.Verified));
    }

    [Theory]
    [InlineData("CN=sw-lab-02.example.com, O=Example", World.Dns)]
    [InlineData(World.Subject, "sw-lab-02.example.com")]
    public async Task Names_outside_the_inventory_are_refused(string subject, string dns) => Expect.Refused(
        RefusalReason.NamesNotAccepted,
        await _world.BeginEnroll(await _world.Open(), World.Request(_key, subject, dns)));

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("EXAMPLE.com", true)]
    [InlineData("other.example, example.com", true)]
    [InlineData("other.example", false)]
    [InlineData("ample.com", false)]
    [InlineData(World.Dns, false)]
    public async Task Domains_of_the_profile_limit_the_names_even_those_of_the_inventory(string domains, bool accepted)
    {
        _world.Set((CertificateProfile p) => p with { DnsDomains = domains.Split(", ") });
        var decision = await _world.BeginEnroll(await _world.Open(), World.Request(_key));
        if (accepted)
        {
            Assert.IsType<EnrollmentDecision.Approved>(decision);
        }
        else
        {
            Expect.Refused(RefusalReason.NamesNotAccepted, decision);
        }
    }

    [Theory]
    [InlineData("CN=sw1.net.example.com", "sw1.net.example.com", null)]
    [InlineData("O=Example, CN=SW1", "SW1.Net.Example.COM", null)]
    [InlineData("CN=sw1", null, null)]
    [InlineData("CN=192.0.2.10", null, null)]
    [InlineData("O=Example", null, null)]
    [InlineData("CN=dc1.example.com", null, "dc1.example.com")]
    [InlineData("CN=sw1", "dc1.example.com", "dc1.example.com")]
    [InlineData("CN=sw1", "net.example.com", "net.example.com")]
    [InlineData("CN=sw1", "dc1", "dc1")]
    [InlineData("CN=sw1", "dc1.badnet.example.com", "dc1.badnet.example.com")]
    [InlineData("CN=dc1.example.com.", null, "dc1.example.com.")]
    [InlineData("CN=dc1.example.com x.net.example.com", null, "dc1.example.com x.net.example.com")]
    [InlineData("CN=dc1\uff0eexample\u3002com", null, "dc1\uff0eexample\u3002com")]
    [InlineData("CN=sw1, CN=dc1.example.com", null, "dc1.example.com")]
    public void Names_must_be_below_a_domain_of_the_profile(string subject, string? dns, string? refused)
    {
        var profile = new CertificateProfile("web", "Lab") { DnsDomains = ["net.example.com"] };
        var allowed = new AuthorizationSettings { Subjects = [subject], DnsNames = dns is null ? [] : [dns], IpAddresses = ["192.0.2.10"] }
            .Convert(Guid.NewGuid(), "web");
        Assert.Equal(refused, DomainLimit.FindRefusedName(profile, allowed.Subjects, allowed.AlternativeNames));
        Assert.Null(DomainLimit.FindRefusedName(profile with { DnsDomains = [] }, allowed.Subjects, allowed.AlternativeNames));
    }

    [Theory]
    [InlineData(true, "dc1.example.com")]
    [InlineData(false, "(not a text).")]
    public void Unusual_common_names_are_checked_too(bool text, string refused)
    {
        // One element of the subject with two values, the second of which is a common name.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSetOf())
        {
            Write("2.5.4.11", () => writer.WriteCharacterString(UniversalTagNumber.UTF8String, "a"));
            Write("2.5.4.3", () =>
            {
                if (text)
                {
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, "dc1.example.com");
                }
                else
                {
                    writer.WriteOctetString("dc1.example.com"u8);
                }
            });
        }

        var profile = new CertificateProfile("web", "Lab") { DnsDomains = ["net.example.com"] };
        Assert.Equal(refused, DomainLimit.FindRefusedName(profile, [writer.Encode()], []));

        void Write(string type, Action value)
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(type);
                value();
            }
        }
    }

    [Fact]
    public async Task Request_with_fewer_names_than_the_inventory_is_accepted() => Assert.IsType<EnrollmentDecision.Approved>(
        await _world.BeginEnroll(await _world.Open(), World.Request(_key, dns: null)));

    [Fact]
    public async Task Simultaneous_requests_cannot_share_a_code()
    {
        var code = await _world.Open();
        using var other = World.NewKey();
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
        Expect.Refused(RefusalReason.CodeInUse, await _world.BeginEnroll(code, World.Request(other)));
        Assert.IsType<EnrollmentDecision.Deferred>(await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact, Trait("Requirement", "E-13")]
    public async Task E13_lost_response_is_answered_with_the_same_certificate()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        var delivery = await _world.Submit(await _world.BeginEnroll(code, request), request);
        var certificate = Assert.IsType<DeliveryDecision.Release>(delivery).Certificate;

        // The client signs again: the request differs, but the key is the same.
        var again = await _world.BeginEnroll(code, World.Request(_key));
        Assert.Equal(certificate, Assert.IsType<EnrollmentDecision.AlreadyIssued>(again).Certificate);

        _world.SetState(certificate, CertificateState.Revoking);
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(_key)));

        _world.SetState(certificate, CertificateState.Active);
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll(code, World.Request(_key)));
    }

    [Fact]
    public async Task Pending_request_is_retrieved_and_never_submitted_twice()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Pending(new("42"));
        var delivery = await _world.Submit(await _world.BeginEnroll(code, request), request);
        Assert.Equal(TimeSpan.FromMinutes(5), Assert.IsType<DeliveryDecision.Deferred>(delivery).RetryAfter);

        // The code expires in the meantime, but stays valid for this request.
        _world.Clock.Now += TimeSpan.FromHours(30);
        var retry = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
        Assert.Equal(new("42"), retry.PendingRequest);

        var issued = _world.Authority.Issue(request);
        Assert.IsType<DeliveryDecision.Release>(
            await _world.Service.CompleteAsync(retry.EnrollmentId, issued, TestContext.Current.CancellationToken));
        Assert.Equal(1, _world.Authority.Submissions);
    }

    [Fact]
    public async Task Denied_request_reopens_the_code()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Denied("template rule 12");
        Expect.Refused(
            RefusalReason.AuthorityDenied, await _world.Submit(await _world.BeginEnroll(code, request), request));
        Assert.Equal("template rule 12", Assert.Single(_world.Store.Current.Enrollments.Values).Detail);

        _world.Authority.Answer = null;
        Assert.IsType<DeliveryDecision.Release>(
            await _world.Submit(await _world.BeginEnroll(code, request), request));
    }

    [Fact]
    public async Task Request_that_never_reached_the_authority_can_be_sent_again()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: false);
        Expect.Refused(
            RefusalReason.AuthorityUnavailable, await _world.Submit(await _world.BeginEnroll(code, request), request));
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, request));
    }

    [Fact]
    public async Task Request_with_an_unknown_result_is_not_sent_again()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true);
        var decision = await _world.BeginEnroll(code, request);
        Assert.IsType<DeliveryDecision.Deferred>(await _world.Submit(decision, request));
        Assert.IsType<EnrollmentDecision.Deferred>(await _world.BeginEnroll(code, request));

        // The result is found later in the records of the authority.
        var id = Assert.IsType<EnrollmentDecision.Approved>(decision).EnrollmentId;
        Assert.IsType<DeliveryDecision.Release>(
            await _world.Service.CompleteAsync(id, _world.Authority.Issue(request), TestContext.Current.CancellationToken));
        Assert.IsType<EnrollmentDecision.AlreadyIssued>(await _world.BeginEnroll(code, request));
    }

    [Fact]
    public async Task Device_banned_during_issuance_receives_nothing()
    {
        var request = World.Request(_key);
        var decision = await _world.BeginEnroll(await _world.Open(), request);
        _world.Set((Device d) => d with { State = DeviceState.Banned });
        Expect.Refused(RefusalReason.DeviceNotAuthorized, await _world.Submit(decision, request));
        AssertWithheld();
    }

    [Fact]
    public async Task Code_cancelled_during_issuance_delivers_nothing()
    {
        var request = World.Request(_key);
        var decision = await _world.BeginEnroll(await _world.Open(), request);
        await _world.Open();
        Expect.Refused(RefusalReason.CertificateWithheld, await _world.Submit(decision, request));
        AssertWithheld();
    }

    [Fact]
    public async Task New_code_takes_over_a_pending_request()
    {
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Pending(new("42"));
        await _world.Submit(await _world.BeginEnroll(await _world.Open(), request), request);

        var retry = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(await _world.Open(), request));
        Assert.Equal(new("42"), retry.PendingRequest);
        Assert.IsType<DeliveryDecision.Release>(
            await _world.Service.CompleteAsync(retry.EnrollmentId, _world.Authority.Issue(request), TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("key", "public key")]
    [InlineData("subject", "subject")]
    [InlineData("names", "alternative names")]
    [InlineData("usage", "extended key usage")]
    [InlineData("hash", "signature algorithm")]
    [InlineData("authority", "authority certificate")]
    [InlineData("long", "validity period")]
    [InlineData("expired", "validity period")]
    [InlineData("chain", "issuer")]
    [InlineData("garbage", "unreadable certificate")]
    public async Task Certificate_that_differs_from_the_approval_is_withheld(string mistake, string cause)
    {
        using var stranger = new LabAuthority(_world.Clock);
        var authority = _world.Authority;
        authority.OtherKey = mistake == "key";
        authority.Subject = mistake == "subject" ? "CN=other.example.com" : null;
        authority.KeepNames = mistake != "names";
        authority.Usages = mistake == "usage" ? [Oids.ClientAuthentication] : authority.Usages;
        authority.Hash = mistake == "hash" ? HashAlgorithmName.SHA256 : authority.Hash;
        authority.AsAuthority = mistake == "authority";
        authority.Validity = mistake switch
        {
            "long" => TimeSpan.FromDays(733),
            "expired" => TimeSpan.FromMinutes(9),
            _ => authority.Validity,
        };
        var request = World.Request(_key);
        authority.Answer = mistake switch
        {
            "chain" => stranger.Issue(request),
            "garbage" => new AuthorityOutcome.Issued([1, 2, 3], new("7")),
            _ => null,
        };

        var delivery = await _world.Submit(await _world.BeginEnroll(await _world.Open(), request), request);

        Expect.Refused(RefusalReason.CertificateWithheld, delivery);
        var alert = Assert.Single(_world.Store.Current.Alerts);
        Assert.Equal((EnrollmentAlertKind.CertificateWithheld, cause), (alert.Kind, alert.Detail));
        Assert.Empty(_world.Store.Current.Keys);
        Assert.DoesNotContain(_world.Store.Current.Certificates.Values, c => c.State == CertificateState.Active);
        Assert.Equal(mistake == "garbage" ? 0 : 1, _world.Store.Current.Certificates.Count);
    }

    [Fact]
    public async Task Certificate_already_known_is_withheld_without_changing_its_owner()
    {
        var other = await _world.Enroll(_key, _world.OtherDevice);
        using var key = World.NewKey();
        var request = World.Request(key);
        _world.Authority.Answer = new AuthorityOutcome.Issued(other, new("7"));
        Expect.Refused(
            RefusalReason.CertificateWithheld,
            await _world.Submit(await _world.BeginEnroll(await _world.Open(), request), request));
        Assert.Equal(CertificateState.Active, _world.Record(other).State);
        Assert.Equal(_world.OtherDevice.Id, _world.Record(other).DeviceId);
    }

    [Fact]
    public async Task Same_result_reported_twice_is_released_once_more_unless_the_device_is_blocked()
    {
        var request = World.Request(_key);
        var decision = await _world.BeginEnroll(await _world.Open(), request);
        var id = Assert.IsType<EnrollmentDecision.Approved>(decision).EnrollmentId;
        var issued = _world.Authority.Issue(request);
        Task<DeliveryDecision> Report() =>
            _world.Service.CompleteAsync(id, issued, TestContext.Current.CancellationToken);

        Assert.IsType<DeliveryDecision.Release>(await Report());
        Assert.IsType<DeliveryDecision.Release>(await Report());
        Assert.Single(_world.Store.Current.Certificates);
        _world.Set((Device d) => d with { State = DeviceState.Banned });
        Expect.Refused(RefusalReason.DeviceNotAuthorized, await Report());
        Assert.Equal(CertificateState.Active, Assert.Single(_world.Store.Current.Certificates.Values).State);
    }

    [Fact]
    public async Task Failed_retrieval_keeps_the_request_pending()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Pending(new("42"));
        await _world.Submit(await _world.BeginEnroll(code, request), request);
        var retry = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, request));
        Assert.IsType<DeliveryDecision.Deferred>(await _world.Service.CompleteAsync(
            retry.EnrollmentId, new AuthorityOutcome.Unavailable(false), TestContext.Current.CancellationToken));
        Assert.Equal(retry, await _world.BeginEnroll(code, request));
    }

    [Fact]
    public async Task Late_start_of_validity_is_delivered_with_an_alert()
    {
        _world.Authority.Backdating = TimeSpan.FromMinutes(-1);
        await _world.Enroll(_key);
        Assert.Equal(EnrollmentAlertKind.ValidityStartsTooLate, Assert.Single(_world.Store.Current.Alerts).Kind);
    }

    [Fact]
    public async Task Key_of_another_device_is_refused()
    {
        await _world.Enroll(_key, _world.OtherDevice);
        Expect.Refused(
            RefusalReason.KeyNotAccepted, await _world.BeginEnroll(await _world.Open(), World.Request(_key)));
    }

    [Fact]
    public async Task Key_being_enrolled_by_another_device_is_refused()
    {
        var code = await _world.Open(_world.OtherDevice);
        await _world.BeginEnroll(code, World.Request(_key), "sw-lab-02");
        Expect.Refused(
            RefusalReason.KeyNotAccepted, await _world.BeginEnroll(await _world.Open(), World.Request(_key)));
    }

    [Fact]
    public async Task Sixth_certificate_of_the_day_is_refused()
    {
        for (var i = 0; i < 5; i++)
        {
            using var key = World.NewKey();
            await _world.Enroll(key);
        }

        var refused = Assert.IsType<EnrollmentDecision.Refused>(
            await _world.BeginEnroll(await _world.Open(), World.Request(_key))).Refusal;
        Assert.Equal(RefusalReason.TooManyCertificates, refused.Reason);
        Assert.NotNull(refused.RetryAfter);

        _world.Clock.Now += TimeSpan.FromHours(24);
        await _world.Enroll(_key);
    }

    [Fact]
    public async Task Failures_slow_down_one_source_and_do_not_cancel_the_code()
    {
        var code = await _world.Open();
        var request = World.Request(_key);
        for (var i = 0; i < 20; i++)
        {
            Expect.Refused(RefusalReason.CredentialsInvalid, await _world.BeginEnroll("wrong", request));
        }

        Expect.Refused(RefusalReason.TooManyFailures, await _world.BeginEnroll(code, request));
        _world.Source = IPAddress.Parse("192.0.2.11");
        Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, request));
        _world.Source = IPAddress.Parse("::ffff:192.0.2.10");
        Expect.Refused(RefusalReason.TooManyFailures, await _world.BeginEnroll(code, request));
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        Assert.IsType<EnrollmentDecision.Deferred>(await _world.BeginEnroll(code, request));
    }

    [Fact]
    public async Task Failures_are_also_limited_for_a_source_that_changes_names()
    {
        for (var i = 0; i < 100; i++)
        {
            Expect.Refused(
                RefusalReason.CredentialsInvalid, await _world.BeginEnroll("wrong", [], $"name-{i}"));
        }

        Expect.Refused(RefusalReason.TooManyFailures, await _world.BeginEnroll("wrong", [], "name-100"));
    }

    [Fact]
    public async Task Other_operations_are_refused() => Expect.Refused(
        RefusalReason.UnsupportedOperation, await _world.Service.BeginAsync(
            new(EstOperation.CaCerts, null, [], _world.Source, ChannelBindingResult.NotProvided), TestContext.Current.CancellationToken));

    [Fact]
    public void Refusals_never_reveal_the_state_of_a_device()
    {
        var all = Enum.GetValues<RefusalReason>().Select(r => new Refusal(r)).ToList();
        Assert.All(all, r => Assert.InRange(r.StatusCode, 400, 599));
        Assert.All(all, r => Assert.NotEmpty(r.ClientMessage));
        Assert.All(all, r => Assert.True(r.ClientMessage.All(char.IsAscii)));

        // States of a device that must look the same from outside.
        RefusalReason[] hidden =
            [RefusalReason.DeviceNotAuthorized, RefusalReason.EnrollmentRequired, RefusalReason.RenewalNotAllowed, RefusalReason.CertificateNotAccepted];
        Assert.Single(all.Where(r => hidden.Contains(r.Reason)).Select(r => (r.StatusCode, r.ClientMessage)).Distinct());
        Assert.Equal(401, new Refusal(RefusalReason.CredentialsInvalid).StatusCode);
    }

    private void AssertWithheld()
    {
        Assert.Equal(CertificateState.Withheld, Assert.Single(_world.Store.Current.Certificates.Values).State);
        Assert.Equal(EnrollmentAlertKind.CertificateWithheld, Assert.Single(_world.Store.Current.Alerts).Kind);
    }
}

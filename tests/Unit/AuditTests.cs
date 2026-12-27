//===============================================================================================================
// Name        : AuditTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the audit log.
// Description : Format of the hashes, search for alterations, and events recorded by the decisions.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.AuditTests
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Protocol;
using AegisEST.Security;

namespace AegisEST.Tests.Unit;

/// <summary>Audit log: its hashes, what is recorded, and what must never be.</summary>
public sealed class AuditTests : IDisposable
{
    private static readonly AuditEntry Example = new(
        new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero), World.Operator, AuditAction.DeviceBanned, AuditResult.Success)
    {
        Source = "192.0.2.10",
        Device = "sw-lab-01",
        Profile = "web",
        SerialNumber = "1A",
        OperationId = new("11111111-2222-3333-4444-555555555555"),
        Detail = "volé",
    };

    private static readonly AuditAuthor Device = new(AuditAuthorKind.Device, "sw-lab-01");
    private static readonly AuditAuthor Unknown = new(AuditAuthorKind.Device);

    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private System.Collections.Immutable.ImmutableList<AuditEntry> Events => _world.Store.Current.Events;

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Fact]
    public void Hash_follows_the_documented_format()
    {
        // Written by hand from docs/security/README.md, so that another program can check an export.
        var text = "16:aegisest-audit-1,1:1,64:" + new string('0', 64) + ",28:2026-03-01T12:00:00.0000000Z,"
            + "8:Operator,12:LAB\\operator,12:DeviceBanned,7:Success,10:192.0.2.10,9:sw-lab-01,3:web,2:1A,"
            + "36:11111111-2222-3333-4444-555555555555,5:volé,";
        var expected = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)));
        Assert.Equal(new(1, Example, new('0', 64), expected), AuditChain.Append(null, Example));
    }

    [Fact]
    public void Absent_and_empty_values_have_different_hashes() => Assert.NotEqual(
        AuditChain.Append(null, Example with { Detail = null }).Hash,
        AuditChain.Append(null, Example with { Detail = "" }).Hash);

    [Fact]
    public void Any_change_in_the_log_is_found()
    {
        var events = new List<AuditEvent>();
        for (var i = 0; i < 4; i++)
        {
            events.Add(AuditChain.Append(events.LastOrDefault(), Example with { Detail = $"{i}" }));
        }

        Assert.Equal(new(4, events[3].Hash, true), AuditChain.Check(events));
        Assert.Equal(new(0, AuditChain.Start, true), AuditChain.Check([]));

        var broken = new AuditCheck(1, events[0].Hash, false);
        Assert.Equal(broken, AuditChain.Check([events[0], events[2], events[3]]));
        Assert.Equal(broken, AuditChain.Check([events[0], events[2], events[1], events[3]]));
        Assert.Equal(
            broken, AuditChain.Check([events[0], events[1] with { Entry = Example }, events[2], events[3]]));

        // The changed event has a correct hash of its own: the next one gives it away.
        var forged = AuditChain.Append(events[0], Example);
        Assert.Equal(new(2, forged.Hash, false), AuditChain.Check([events[0], forged, events[2], events[3]]));

        // Linking the next event to it is not enough: its hash covers the link.
        Assert.Equal(
            new(2, forged.Hash, false),
            AuditChain.Check([events[0], forged, events[2] with { PreviousHash = forged.Hash }, events[3]]));

        // The first events cannot be dropped.
        Assert.Equal(new(0, AuditChain.Start, false), AuditChain.Check(events.Skip(1)));
    }

    [Fact]
    public async Task Enrollment_and_renewal_are_recorded_from_the_code_to_the_certificate()
    {
        var certificate = await _world.Enroll(_key);
        var id = Assert.Single(_world.Store.Current.Enrollments.Keys);
        AuditEntry Entry(AuditAuthor author, AuditAction action) =>
            new(_world.Clock.Now, author, action, AuditResult.Success) { Device = "sw-lab-01", Profile = "web" };
        Assert.Equal(
            [
                Entry(World.Operator, AuditAction.EnrollmentOpened),
                Entry(Device, AuditAction.CertificateRequested) with
                {
                    Source = "192.0.2.10", OperationId = id, Detail = "SimpleEnroll",
                },
                Entry(Device, AuditAction.CertificateIssued) with { OperationId = id, SerialNumber = Serial(certificate) },
            ],
            Events);

        using var newKey = World.NewKey();
        var request = World.Request(newKey);
        await _world.Submit(await _world.BeginRenew(certificate, request), request);
        Assert.Equal(5, Events.Count);
        Assert.Equal(
            (AuditAction.CertificateRequested, "SimpleReenroll", Device),
            (Events[3].Action, Events[3].Detail, Events[3].Author));
    }

    [Fact]
    public async Task Refusals_are_recorded_with_their_reason()
    {
        var code = await _world.Open();
        await _world.BeginEnroll(code, World.Request(_key, "CN=other"));
        await _world.BeginEnroll("wrong", World.Request(_key));
        Assert.Equal(
            new AuditEntry(_world.Clock.Now, Device, AuditAction.CertificateRequested, AuditResult.Refused)
            {
                Source = "192.0.2.10",
                Device = "sw-lab-01",
                Profile = "web",
                Detail = "NamesNotAccepted",
            },
            Events[1]);

        // The client has not proved that it is this device.
        Assert.Equal(
            Events[1] with { Author = Unknown, Detail = "CredentialsInvalid" }, Events[2]);
    }

    [Fact]
    public async Task Refused_renewal_names_the_owner_of_the_certificate_presented()
    {
        // Shows that a banned device keeps trying.
        var certificate = await _world.Enroll(_key);
        _world.SetState(certificate, CertificateState.Revoking);
        await _world.BeginRenew(certificate, World.Request(_key));
        Assert.Equal(
            (Unknown, "sw-lab-01", "CertificateNotAccepted"),
            (Events[^1].Author, Events[^1].Device, Events[^1].Detail));
    }

    [Fact]
    public async Task Code_is_never_recorded_even_when_sent_as_the_name()
    {
        var code = await _world.Open();
        await _world.BeginEnroll("sw-lab-01", World.Request(_key), code);
        Assert.Null(Events[1].Device);
        await _world.BeginEnroll(code, World.Request(_key));
        Assert.All(Events, e => Assert.DoesNotContain(code, e.ToString(), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Request_without_credentials_is_not_an_event()
    {
        // HTTP clients often start this way.
        await _world.Service.BeginAsync(
            new(EstOperation.SimpleEnroll, null, World.Request(_key), _world.Source, ChannelBindingResult.NotProvided),
            Cancellation);
        Assert.Empty(Events);
    }

    [Fact]
    public async Task Same_refusal_is_recorded_once_in_ten_minutes()
    {
        for (var i = 0; i < 3; i++)
        {
            await _world.BeginRenew(null, World.Request(_key));
        }

        Assert.Equal("CertificateMissing", Assert.Single(Events).Detail);
        _world.Source = IPAddress.Parse("192.0.2.11");
        await _world.BeginRenew(null, World.Request(_key));
        Assert.Equal(2, Events.Count);
        _world.Label = "missing";
        await _world.BeginRenew(null, World.Request(_key));
        Assert.Equal(("UnknownLabel", null), (Events[2].Detail, Events[2].Profile));
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        await _world.BeginRenew(null, World.Request(_key));
        Assert.Equal(4, Events.Count);
    }

    [Fact]
    public async Task Same_refusal_of_two_devices_is_recorded_twice()
    {
        foreach (var device in new[] { _world.Device, _world.OtherDevice })
        {
            await _world.BeginEnroll(await _world.Open(device), World.Request(_key, "CN=other"), device.Name);
        }

        Assert.Equal(["sw-lab-01", "sw-lab-02"], Events.Where(e => e.Result == AuditResult.Refused).Select(e => e.Device));
    }

    [Fact]
    public async Task Every_wrong_code_is_recorded_until_the_limit()
    {
        for (var i = 0; i < 25; i++)
        {
            await _world.BeginEnroll("wrong", World.Request(_key));
        }

        Assert.Equal(20, Events.Count(e => e.Detail == "CredentialsInvalid"));
        Assert.Single(Events, e => e.Detail == "TooManyFailures");
    }

    [Fact]
    public async Task Each_answer_of_the_authority_is_recorded_once()
    {
        var request = new AuthorityRequestId("7");
        var id = await Approved();
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Pending(request), Cancellation);
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Pending(request), Cancellation);
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Unavailable(false), Cancellation);
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Denied("not allowed"), Cancellation);
        Assert.Equal([(AuditResult.Pending, null), (AuditResult.Refused, "not allowed")], Answers());

        id = await Approved();
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Unavailable(false), Cancellation);
        id = await Approved();
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Unavailable(true), Cancellation);
        await _world.Service.CompleteAsync(id, new AuthorityOutcome.Unavailable(true), Cancellation);
        Assert.Equal(
            [(AuditResult.Failed, "AuthorityUnavailable"), (AuditResult.Pending, "The authority may have received it")],
            Answers().Skip(2));
    }

    [Fact]
    public async Task Withheld_certificate_is_recorded_with_its_number()
    {
        var request = World.Request(_key);
        var decision = await _world.BeginEnroll(await _world.Open(), request);
        _world.Set((Device d) => d with { State = DeviceState.Banned });
        await _world.Submit(decision, request);
        Assert.Equal(
            (AuditAction.CertificateIssued, AuditResult.Failed, "Withheld: device no longer authorized",
                Serial(Assert.Single(_world.Store.Current.Certificates.Values).Der)),
            (Events[^1].Action, Events[^1].Result, Events[^1].Detail, Events[^1].SerialNumber));
    }

    [Fact]
    public async Task State_changes_are_recorded_with_their_author_and_reason()
    {
        await _world.Store.TransactAsync(
            s =>
            {
                var (id, now) = (_world.Device.Id, _world.Clock.Now);
                DeviceLifecycle.Disable(s, id, World.Operator, now);
                DeviceLifecycle.Enable(s, id, World.Operator, now);
                DeviceLifecycle.Ban(s, id, "stolen", World.Operator, now);
                DeviceLifecycle.Reinstate(s, id, World.Operator, now);
                return true;
            },
            Cancellation);
        AuditEntry Entry(AuditAction action) =>
            new(_world.Clock.Now, World.Operator, action, AuditResult.Success) { Device = "sw-lab-01" };
        Assert.Equal(
            [
                Entry(AuditAction.DeviceDisabled), Entry(AuditAction.DeviceEnabled),
                Entry(AuditAction.DeviceBanned) with { Detail = "stolen" }, Entry(AuditAction.DeviceReinstated),
            ],
            Events);
    }

    private static string Serial(byte[] certificate)
    {
        using var parsed = X509CertificateLoader.LoadCertificate(certificate);
        return parsed.SerialNumber;
    }

    private async Task<Guid> Approved()
    {
        using var key = World.NewKey();
        var decision = await _world.BeginEnroll(await _world.Open(), World.Request(key));
        return Assert.IsType<EnrollmentDecision.Approved>(decision).EnrollmentId;
    }

    private IEnumerable<(AuditResult Result, string? Detail)> Answers() =>
        Events.Where(e => e.Action == AuditAction.CertificateIssued).Select(e => (e.Result, e.Detail));

    [Fact]
    public void Shortened_log_is_intact_only_if_the_removal_is_recorded()
    {
        var events = new List<AuditEvent>();
        for (var i = 1; i <= 4; i++)
        {
            events.Add(AuditChain.Append(events.LastOrDefault(), Example with { Detail = $"{i}" }));
        }

        events.Add(AuditChain.Append(events[^1], AuditChain.Shorten(events[1], Example.At)));
        Assert.Equal(new(5, events[4].Hash, true) { First = 3 }, AuditChain.Check(events.Skip(2)));

        // The whole log, as the syslog server has it, is intact as well.
        Assert.Equal(new(5, events[4].Hash, true), AuditChain.Check(events));

        // More was removed than recorded, or less, or the first event was changed.
        Assert.Equal(new(0, AuditChain.Start, false), AuditChain.Check(events.Skip(3)));
        Assert.Equal(new(0, AuditChain.Start, false), AuditChain.Check(events.Skip(1)));
        Assert.False(AuditChain.Check([events[2] with { PreviousHash = events[0].Hash }, .. events.Skip(3)]).IsIntact);
        Assert.False(AuditChain.Check([events[2] with { Entry = Example }, .. events.Skip(3)]).IsIntact);

        // Only AegisEST itself removes events.
        var forged = AuditChain.Append(events[3], events[4].Entry with { Author = new(AuditAuthorKind.Operator, "x") });
        Assert.False(AuditChain.Check([events[2], events[3], forged]).IsIntact);
    }
}

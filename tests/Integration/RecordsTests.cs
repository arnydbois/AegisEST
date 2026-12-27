//===============================================================================================================
// Name        : RecordsTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the comparison with the records of the authority.
// Description : Lost answers, unknown certificates and failures, with simulated records.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.RecordsTests
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Service;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>Comparison with the records of the authority, here simulated. A real one is used in AdcsTests.</summary>
public sealed class RecordsTests : IDisposable
{
    private const string Gateway = "LAB\\est-gateway$";

    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();
    private readonly Records _records = new();
    private readonly RecordsRun _run;

    public RecordsTests() => _run = new(
        new() { Database = "", Channel = new() { Address = "", PeerAccount = "lab\\EST-gateway$" } }, Database.Store,
        _world.Service, new([], canRevoke: true, canReadRecords: true), _world.Clock, NullLogger<RecordsRun>.Instance, _records);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private SqliteTestStore Database => (SqliteTestStore)_world.Store;

    private EnrollmentRecord Enrollment => Assert.Single(_world.Store.Current.Enrollments.Values);

    private IReadOnlyList<UnknownCertificate> Unknown => Database.Run(s => s.ListUnknownCertificates(_world.Clock.Now));

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Fact]
    public async Task Lost_answer_is_found_again_and_the_device_receives_its_certificate()
    {
        var (code, id) = await Lose();
        var issued = _world.Authority.Issue(World.Request(_key));
        _records.Add(new(new("12"), AuthorityRecordState.Issued, Gateway) { CorrelationId = id }, issued.Certificate);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal((EnrollmentState.Pending, new AuthorityRequestId("12")), (Enrollment.State, Enrollment.AuthorityRequest));

        // The gateway takes the certificate at the next attempt of the device.
        var decision = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
        Assert.Equal(new AuthorityRequestId("12"), decision.PendingRequest);
        Assert.IsType<DeliveryDecision.Release>(
            await _world.Service.CompleteAsync(id, issued with { Request = new("12") }, Cancellation));
        await _run.RunOnceAsync(Cancellation);
        Assert.Empty(Unknown);
    }

    [Fact]
    public async Task Request_that_the_authority_never_received_can_be_sent_again()
    {
        var (code, _) = await Lose();
        _records.Add(new(new("12"), AuthorityRecordState.Issued, "LAB\\other") { CorrelationId = Guid.NewGuid() }, null);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(EnrollmentState.Unknown, Enrollment.State);

        // A slow call could still arrive.
        _world.Clock.Now += TimeSpan.FromMinutes(15);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(EnrollmentState.NotSubmitted, Enrollment.State);
        Assert.Equal(
            (AuditAction.CertificateIssued, AuditResult.Failed, "The authority never received it"),
            _world.Store.Current.Events.Where(e => e.Action == AuditAction.CertificateIssued)
                .Select(e => (e.Action, e.Result, e.Detail)).Last());
        var again = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
        Assert.Null(again.PendingRequest);
    }

    [Fact]
    public async Task Failure_to_read_the_records_settles_nothing()
    {
        await Lose();
        _world.Clock.Now += TimeSpan.FromHours(1);
        _records.Broken = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => _run.RunOnceAsync(Cancellation));
        Assert.Equal(EnrollmentState.Unknown, Enrollment.State);
    }

    [Fact]
    public async Task Request_being_sent_is_left_alone()
    {
        await _world.BeginEnroll(await _world.Open(), World.Request(_key));
        await _run.RunOnceAsync(Cancellation);
        _world.Clock.Now += TimeSpan.FromMinutes(14);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(EnrollmentState.Submitting, Enrollment.State);

        // The gateway stopped before it could answer.
        _world.Clock.Now += TimeSpan.FromMinutes(1);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(EnrollmentState.NotSubmitted, Enrollment.State);
    }

    [Fact]
    public async Task Certificate_issued_for_a_device_banned_since_is_to_be_revoked()
    {
        var (_, id) = await Lose();
        Database.Run(s => DeviceLifecycle.Ban(s, _world.Device.Id, "stolen", World.Operator, _world.Clock.Now));
        var issued = _world.Authority.Issue(World.Request(_key));
        _records.Add(new(new("12"), AuthorityRecordState.Issued, Gateway) { CorrelationId = id }, issued.Certificate);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(CertificateState.Withheld, _world.Record(issued.Certificate).State);
    }

    [Fact]
    public async Task Pending_request_of_a_banned_device_is_followed_until_its_result()
    {
        var decision = Assert.IsType<EnrollmentDecision.Approved>(
            await _world.BeginEnroll(await _world.Open(), World.Request(_key)));
        await _world.Service.CompleteAsync(
            decision.EnrollmentId, new AuthorityOutcome.Pending(new("12")), Cancellation);
        Database.Run(s => DeviceLifecycle.Ban(s, _world.Device.Id, "stolen", World.Operator, _world.Clock.Now));
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(EnrollmentState.Pending, Enrollment.State);

        var issued = _world.Authority.Issue(World.Request(_key));
        _records.Results["12"] = issued with { Request = new("12") };
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(CertificateState.Withheld, _world.Record(issued.Certificate).State);
    }

    [Fact]
    public async Task Certificate_never_claimed_is_known_after_a_day()
    {
        var (_, id) = await Lose();
        var issued = _world.Authority.Issue(World.Request(_key));
        _records.Add(new(new("12"), AuthorityRecordState.Issued, Gateway) { CorrelationId = id }, issued.Certificate);
        await _run.RunOnceAsync(Cancellation);
        _world.Clock.Now += TimeSpan.FromDays(1);
        await _run.RunOnceAsync(Cancellation);

        // It can be revoked by a ban from now on.
        Assert.Equal(CertificateState.Active, _world.Record(issued.Certificate).State);
    }

    [Fact]
    public async Task Lost_refusal_is_recorded_with_its_reason()
    {
        var (_, id) = await Lose();
        _records.Results["12"] = new AuthorityOutcome.Denied("not allowed");
        _records.Add(new(new("12"), AuthorityRecordState.Refused, Gateway) { CorrelationId = id }, null);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal((EnrollmentState.Denied, "not allowed"), (Enrollment.State, Enrollment.Detail));
    }

    [Fact]
    public async Task Certificate_requested_by_the_gateway_without_approval_is_reported()
    {
        await _world.Enroll(_key);
        AddInventory("web-number");
        var (serial, record) = Issued("20", Gateway);
        _records.Add(record, null);
        await _run.RunOnceAsync(Cancellation);
        var found = Assert.Single(Unknown);
        Assert.Equal(
            new(serial, UnknownCertificateKind.NotApproved, "20", Gateway, record.NotAfter!.Value, _world.Clock.Now)
            {
                CommonName = "intruder",
            },
            found);
        var entry = Assert.Single(_world.Store.Current.Events, e => e.Action == AuditAction.UnknownCertificateFound);
        Assert.Equal((serial, AuditAuthorKind.Service), (entry.SerialNumber, entry.Author.Kind));
        Assert.Contains("intruder", entry.Detail, StringComparison.Ordinal);

        // Reported once.
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(found, Assert.Single(Unknown));
        Assert.Single(_world.Store.Current.Events, e => e.Action == AuditAction.UnknownCertificateFound);
    }

    [Fact]
    public async Task Identifier_of_an_enrollment_does_not_hide_a_second_certificate()
    {
        await _world.Enroll(_key);
        AddInventory(null);
        _records.Add(Issued("20", "LAB\\other").Record with { CorrelationId = Enrollment.Id }, null);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(UnknownCertificateKind.NotApproved, Assert.Single(Unknown).Kind);
    }

    [Theory]
    [InlineData("LabWeb", true)]
    [InlineData("web-number", true)]
    [InlineData("other", false)]
    [InlineData(null, false)]
    public async Task Certificate_issued_elsewhere_is_reported_only_with_a_template_of_AegisEST(
        string? template, bool reported)
    {
        // The authority may write a number instead of a name: it is learned from the known certificates.
        await _world.Enroll(_key);
        _records.Add(Issued("20", "LAB\\other").Record with { Template = template }, null);
        AddInventory("web-number");
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(
            reported ? [UnknownCertificateKind.IssuedElsewhere] : [], Unknown.Select(u => u.Kind));
        Assert.DoesNotContain(_world.Store.Current.Events, e => e.Action == AuditAction.UnknownCertificateFound);
    }

    [Fact]
    public async Task Request_in_progress_is_not_reported()
    {
        var (_, id) = await Lose();
        _records.Add(Issued("20", Gateway).Record with { CorrelationId = id }, null);
        await _run.RunOnceAsync(Cancellation);
        Assert.Empty(Unknown);
    }

    [Fact]
    public async Task Revoked_certificate_is_no_longer_listed()
    {
        var (_, record) = Issued("20", Gateway);
        _records.Add(record, null);
        await _run.RunOnceAsync(Cancellation);
        Assert.Single(Unknown);
        _records.Certificates[0] = record with { State = AuthorityRecordState.Revoked };
        _world.Clock.Now += TimeSpan.FromDays(1);
        await _run.RunOnceAsync(Cancellation);
        Assert.Empty(Unknown);
    }

    [Fact]
    public async Task Linked_certificate_is_not_reported_again()
    {
        // The command uses the real date.
        _world.Clock.Now = DateTimeOffset.UtcNow;
        using var outsideKey = World.NewKey();
        var issued = _world.Authority.Issue(World.Request(outsideKey)).Certificate;
        using var parsed = X509CertificateLoader.LoadCertificate(issued);
        _records.Add(
            Issued("20", "LAB\\other").Record with { SerialNumber = parsed.SerialNumber, Template = "LabWeb" }, issued);
        await _run.RunOnceAsync(Cancellation);
        var found = Assert.Single(Unknown);
        Database.Run(s =>
        {
            s.Remove(found);
            return DeviceLifecycle.Link(s, _world.Device.Id, issued, "Request 20", World.Operator, _world.Clock.Now);
        });
        _world.Clock.Now += TimeSpan.FromDays(1);
        await _run.RunOnceAsync(Cancellation);
        Assert.Empty(Unknown);

        var (_, output, _) = await Programs.Command("status", Database.File, "sw-lab-01");
        Assert.Contains($"issued elsewhere\t{parsed.SerialNumber}\t", output, StringComparison.Ordinal);
        Assert.Contains("\tlinked, still valid", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Everything_is_read_once_a_day_and_the_last_day_every_ten_minutes()
    {
        await _run.RunOnceAsync(Cancellation);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal([null], _records.Reads);
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal([null, _world.Clock.Now.AddDays(-1)], _records.Reads);
        _world.Clock.Now += TimeSpan.FromDays(1);
        await _run.RunOnceAsync(Cancellation);
        Assert.Equal(3, _records.Reads.Count);
        Assert.Null(_records.Reads[2]);
    }

    [Fact]
    public async Task Comparison_that_failed_is_tried_again_ten_minutes_later()
    {
        _records.Broken = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => _run.RunOnceAsync(Cancellation));
        await _run.RunOnceAsync(Cancellation);
        _records.Broken = false;
        _world.Clock.Now += TimeSpan.FromMinutes(10);
        await _run.RunOnceAsync(Cancellation);

        // Everything is still to be read.
        Assert.Equal([null, null], _records.Reads);
    }

    [Fact]
    public async Task Command_lists_the_unknown_certificates()
    {
        // The command uses the real date.
        _world.Clock.Now = DateTimeOffset.UtcNow;
        var (serial, record) = Issued("20", Gateway);
        _records.Add(record, null);
        await _run.RunOnceAsync(Cancellation);
        var (code, output, _) = await Programs.Command("unknown", Database.File);
        Assert.Equal(0, code);
        Assert.StartsWith($"NOT APPROVED\t{serial}\tintruder\t{Gateway}\trequest 20\t", output, StringComparison.Ordinal);
    }

    /// <summary>Approves a request whose answer is lost.</summary>
    private async Task<(string Code, Guid Id)> Lose()
    {
        var code = await _world.Open();
        var decision = Assert.IsType<EnrollmentDecision.Approved>(await _world.BeginEnroll(code, World.Request(_key)));
        await _world.Service.CompleteAsync(
            decision.EnrollmentId, new AuthorityOutcome.Unavailable(true), Cancellation);
        return (code, decision.EnrollmentId);
    }

    /// <summary>Gives the certificates of the inventory to the authority. AD CS writes numbers in lower case.</summary>
    private void AddInventory(string? template)
    {
        foreach (var known in _world.Store.Current.Certificates.Values)
        {
            using var parsed = X509CertificateLoader.LoadCertificate(known.Der);
            _records.Add(
                new(new("7"), AuthorityRecordState.Issued, Gateway)
                {
                    SerialNumber = parsed.SerialNumber.ToLowerInvariant(),
                    Template = template,
                    NotAfter = known.NotAfter,
                },
                known.Der);
        }
    }

    private (string Serial, AuthorityRecord Record) Issued(string number, string requester)
    {
        var serial = "3A" + number;
        return (serial, new(new(number), AuthorityRecordState.Issued, requester)
        {
            SerialNumber = serial.ToLower(CultureInfo.InvariantCulture),
            CommonName = "intruder",
            NotAfter = _world.Clock.Now.AddDays(100),
        });
    }

    private sealed class Records : IAuthorityReader
    {
        public List<AuthorityRecord> Certificates { get; } = [];

        public Dictionary<string, AuthorityOutcome> Results { get; } = [];

        public List<DateTimeOffset?> Reads { get; } = [];

        public bool Broken { get; set; }

        public void Add(AuthorityRecord record, byte[]? certificate)
        {
            Certificates.Add(record);
            if (certificate is not null)
            {
                Results[record.Request.Value] = new AuthorityOutcome.Issued(certificate, record.Request);
            }
        }

        public Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(
            DateTimeOffset since, CancellationToken cancellationToken) => Broken
            ? throw new InvalidOperationException("The authority is stopped.")
            : Task.FromResult<IReadOnlyList<AuthorityRecord>>([.. Certificates]);

        public Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(
            DateTimeOffset? since, CancellationToken cancellationToken)
        {
            Reads.Add(since);
            return Broken
                ? throw new InvalidOperationException("The authority is stopped.")
                : Task.FromResult<IReadOnlyList<AuthorityRecord>>([.. Certificates.Where(c => c.SerialNumber is not null)]);
        }

        public Task<AuthorityOutcome> ReadAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
            Task.FromResult(Results.GetValueOrDefault(id.Value) ?? new AuthorityOutcome.Pending(id));
    }
}

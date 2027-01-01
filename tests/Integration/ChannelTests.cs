//===============================================================================================================
// Name        : ChannelTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the channel between the two programs.
// Description : Every question and every answer must arrive unchanged.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.ChannelTests
//===============================================================================================================

using System.Net;
using AegisEST.CA;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Protocol;
using AegisEST.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace AegisEST.Tests.Integration;

/// <summary>Nothing may be lost or changed between the two processes.</summary>
public sealed class ChannelTests
{
    private static readonly Guid Id = Guid.NewGuid();

    public static TheoryData<EnrollmentDecision> Decisions =>
    [
        new EnrollmentDecision.Approved(Id, "LabWeb", null),
        new EnrollmentDecision.Approved(Id, "LabWeb", new("42")),
        new EnrollmentDecision.AlreadyIssued([1, 2]),
        new EnrollmentDecision.Deferred(TimeSpan.FromSeconds(90)),
        .. Enum.GetValues<RefusalReason>().Select(r => new EnrollmentDecision.Refused(new(r, TimeSpan.FromMinutes(5)))),
        new EnrollmentDecision.Refused(new(RefusalReason.CredentialsInvalid, null)),
    ];

    public static TheoryData<AuthorityOutcome> Outcomes =>
    [
        new AuthorityOutcome.Issued([3, 4], new("42")),
        new AuthorityOutcome.Pending(new("43")),
        new AuthorityOutcome.Denied("reason"),
        new AuthorityOutcome.Unavailable(true),
        new AuthorityOutcome.Unavailable(false),
    ];

    public static TheoryData<DeliveryDecision> Deliveries =>
    [
        new DeliveryDecision.Release([5]),
        new DeliveryDecision.Deferred(TimeSpan.FromSeconds(1)),
        new DeliveryDecision.Refused(new(RefusalReason.CredentialsInvalid, null)),
    ];

    [Theory, MemberData(nameof(Decisions), DisableDiscoveryEnumeration = true)]
    public async Task Attempts_and_decisions_cross_the_channel(EnrollmentDecision decision)
    {
        var control = new Fake { Decision = decision };
        var enroll = new EnrollmentAttempt(
            EstOperation.SimpleEnroll, "web", [1], IPAddress.Parse("192.0.2.10"), ChannelBindingResult.Verified)
        {
            Credentials = new("sw-lab-01", "code"),
        };
        var renew = new EnrollmentAttempt(
            EstOperation.SimpleReenroll, null, [2], IPAddress.Parse("2001:db8::1"), ChannelBindingResult.Mismatch)
        {
            ClientCertificate = [9, 9],
        };
        await Run(control, async remote =>
        {
            foreach (var attempt in new[] { enroll, renew })
            {
                Assert.Equivalent(decision, await remote.BeginAsync(attempt, default), strict: true);
                Assert.Equivalent(attempt with { Source = IPAddress.None }, control.Attempt! with { Source = IPAddress.None }, strict: true);
                Assert.Equal(attempt.Source, control.Attempt!.Source);
            }
        });
    }

    [Theory, MemberData(nameof(Outcomes), DisableDiscoveryEnumeration = true)]
    public async Task Results_of_the_authority_cross_the_channel(AuthorityOutcome outcome)
    {
        var control = new Fake();
        await Run(control, remote => remote.CompleteAsync(Id, outcome, default));
        Assert.Equal(Id, control.Completed);
        Assert.IsType(outcome.GetType(), control.Outcome);
        Assert.Equivalent(outcome, control.Outcome, strict: true);
    }

    [Theory, MemberData(nameof(Deliveries), DisableDiscoveryEnumeration = true)]
    public async Task Deliveries_cross_the_channel(DeliveryDecision delivery) =>
        await Run(new() { Delivery = delivery }, async remote =>
        {
            var received = await remote.CompleteAsync(Id, new AuthorityOutcome.Denied(""), default);
            Assert.IsType(delivery.GetType(), received);
            Assert.Equivalent(delivery, received, strict: true);
        });

    [Fact]
    public async Task Labels_cross_the_channel()
    {
        var policy = new RequestPolicy { Curves = ["1.2"], SignatureAlgorithms = ["1.3"], ExtendedKeyUsages = ["1.4"] };
        var control = new Fake { Settings = new([[1], [2, 3]], policy, true) };
        await Run(control, async remote =>
        {
            Assert.Equivalent(control.Settings, await remote.GetLabelAsync("web", default), strict: true);
            Assert.Equal("web", control.Label);
            control.Settings = null;
            Assert.Null(await remote.GetLabelAsync(null, default));
            Assert.Null(control.Label);
        });
    }

    private static async Task Run(Fake control, Func<RemoteDecisions, Task> work)
    {
        var folder = Directory.CreateTempSubdirectory("aegisest-");
        var channel = new ChannelOptions
        {
            Address = OperatingSystem.IsWindows() ? folder.Name : Path.Combine(folder.FullName, "s"),
        };
        var builder = LocalTransport.CreateBuilder("test");
        builder.Services.AddSingleton<IEnrollmentDecisions>(control);
        builder.AddDecisionsServer(channel);
        await using (var server = builder.Build())
        {
            server.MapDecisions();
            await server.StartAsync(TestContext.Current.CancellationToken);

            // Long: a busy build machine can take more than ten seconds for the first call.
            using var remote = new RemoteDecisions(channel, TimeSpan.FromMinutes(1));
            await work(remote);
        }

        folder.Delete(recursive: true);
    }

    private sealed class Fake : IEnrollmentDecisions
    {
        public EstLabelSettings? Settings { get; set; }

        public EnrollmentDecision Decision { get; init; } = new EnrollmentDecision.AlreadyIssued([]);

        public DeliveryDecision Delivery { get; init; } = new DeliveryDecision.Release([]);

        public string? Label { get; private set; }

        public EnrollmentAttempt? Attempt { get; private set; }

        public Guid Completed { get; private set; }

        public AuthorityOutcome? Outcome { get; private set; }

        public Task<EstLabelSettings?> GetLabelAsync(string? label, CancellationToken cancellationToken)
        {
            Label = label;
            return Task.FromResult(Settings);
        }

        public Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken cancellationToken)
        {
            Attempt = attempt;
            return Task.FromResult(Decision);
        }

        public Task<DeliveryDecision> CompleteAsync(
            Guid enrollmentId, AuthorityOutcome outcome, CancellationToken cancellationToken)
        {
            (Completed, Outcome) = (enrollmentId, outcome);
            return Task.FromResult(Delivery);
        }
    }
}

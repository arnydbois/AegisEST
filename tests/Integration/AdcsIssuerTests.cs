//===============================================================================================================
// Name        : AdcsIssuerTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the submission to AD CS.
// Description : Simulated component: meaning of each answer, content of the request, errors, and limit on the
//               calls.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AdcsIssuerTests
//===============================================================================================================

using System.Runtime.InteropServices;
using AegisEST.CA;
using AegisEST.CA.ADCS;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>Reading of the answers of AD CS, with a simulated component. A real authority is used in AdcsTests.</summary>
public sealed class AdcsIssuerTests
{
    private const string Config = "server\\authority";
    private static readonly Guid Correlation = Guid.NewGuid();
    private static readonly AuthorityRequestId Id = new("7");

    private readonly Component _component = new();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<int, AuthorityOutcome> Answers => new()
    {
        { 0, new AuthorityOutcome.Pending(Id) },
        { 1, new AuthorityOutcome.Denied("") },
        { 2, new AuthorityOutcome.Denied("") },
        { 3, new AuthorityOutcome.Issued([1, 2, 3], Id) },
        { 4, new AuthorityOutcome.Issued([1, 2, 3], Id) },
        { 5, new AuthorityOutcome.Pending(Id) },
        { 99, new AuthorityOutcome.Unavailable(true) },
    };

    [Theory, MemberData(nameof(Answers), DisableDiscoveryEnumeration = true)]
    public async Task Each_answer_has_one_meaning(int disposition, AuthorityOutcome expected)
    {
        _component.Disposition = disposition;
        using var issuer = Issuer();
        foreach (var outcome in new[] { await Submit(issuer), await issuer.RetrieveAsync(Id, Cancellation) })
        {
            if (expected is AuthorityOutcome.Denied)
            {
                var reason = Assert.IsType<AuthorityOutcome.Denied>(outcome).Reason;
                Assert.Contains("Denied by the policy", reason, StringComparison.Ordinal);
                Assert.Contains("0x80094012", reason, StringComparison.Ordinal);
                continue;
            }

            Assert.IsType(expected.GetType(), outcome);
            Assert.Equivalent(expected, outcome, strict: true);
        }
    }

    [Fact]
    public async Task Request_is_sent_unchanged_with_its_template_and_enrollment()
    {
        using var issuer = Issuer();
        await Submit(issuer);
        Assert.Equal(0x101, _component.Flags);
        Assert.Equal("CQgH", _component.Request);
        Assert.Equal($"CertificateTemplate:Device\nAegisEstEnrollment:{Correlation}", _component.Attributes);
        Assert.Equal(Config, _component.Config);
        await issuer.RetrieveAsync(new("42"), Cancellation);
        Assert.Equal(42, _component.Retrieved);
    }

    [Theory]
    [InlineData(0x800706BA, false)]
    [InlineData(0x80070005, false)]
    [InlineData(0x800706BE, true)] // The remote procedure call failed.
    [InlineData(0x8000FFFF, true)]
    public async Task Failed_call_is_never_a_refusal(uint error, bool mayHaveBeenSubmitted)
    {
        _component.Error = unchecked((int)error);
        using var issuer = Issuer();
        Assert.Equal(new AuthorityOutcome.Unavailable(mayHaveBeenSubmitted), await Submit(issuer));
        Assert.Equal(new AuthorityOutcome.Unavailable(true), await issuer.RetrieveAsync(Id, Cancellation));
    }

    [Fact]
    public async Task Issued_certificate_that_cannot_be_read_is_asked_for_again()
    {
        _component.CertificateError = unchecked((int)0x800706BE);
        using var issuer = Issuer();
        Assert.Equal(new AuthorityOutcome.Pending(Id), await Submit(issuer));
    }

    [Fact]
    public async Task Template_name_cannot_add_an_attribute()
    {
        using var issuer = Issuer();
        Assert.Equal(new AuthorityOutcome.Unavailable(false), await Submit(issuer, "Device\nSAN:dns=other"));
        Assert.Null(_component.Request);
    }

    [Fact]
    public async Task Calls_that_block_do_not_pile_up()
    {
        using var free = new ManualResetEventSlim();
        using var issuer = new AdcsIssuer(
            Config,
            () =>
            {
                free.Wait(Cancellation);
                return _component;
            },
            NullLogger.Instance)
        { QueueTimeout = TimeSpan.FromMilliseconds(50) };
        var blocked = Enumerable.Range(0, 16).Select(_ => Submit(issuer)).ToList();
        Assert.Equal(new AuthorityOutcome.Unavailable(false), await Submit(issuer));
        free.Set();
        Assert.All(await Task.WhenAll(blocked), o => Assert.IsType<AuthorityOutcome.Issued>(o));
        Assert.IsType<AuthorityOutcome.Issued>(await Submit(issuer));
    }

    [Theory]
    [InlineData("server")]
    [InlineData("server\\")]
    [InlineData("\\authority")]
    [InlineData("a\\b\\c")]
    public void Address_of_the_authority_must_be_complete(string config) =>
        Assert.Throws<InvalidDataException>(() => new AdcsIssuer(config, () => _component, NullLogger.Instance));

    private static Task<AuthorityOutcome> Submit(AdcsIssuer issuer, string template = "Device") =>
        issuer.SubmitAsync(new([9, 8, 7], template, Correlation), Cancellation);

    private AdcsIssuer Issuer() => new(Config, () => _component, NullLogger.Instance);

    private sealed class Component : ICertRequest
    {
        public int Disposition { get; set; } = 3;

        public int Error { get; set; }

        public int CertificateError { get; set; }

        public int Flags { get; private set; }

        public string? Request { get; private set; }

        public string? Attributes { get; private set; }

        public string? Config { get; private set; }

        public int Retrieved { get; private set; }

        public int Submit(int flags, string request, string attributes, string config, out int disposition)
        {
            (Flags, Request, Attributes, Config, disposition) = (flags, request, attributes, config, Disposition);
            return Error;
        }

        public int RetrievePending(int requestId, string config, out int disposition)
        {
            (Retrieved, disposition) = (requestId, Disposition);
            return Error;
        }

        public int GetLastStatus(out int status)
        {
            status = unchecked((int)0x80094012); // CERTSRV_E_TEMPLATE_DENIED
            return 0;
        }

        public int GetRequestId(out int requestId)
        {
            requestId = 7;
            return 0;
        }

        public int GetDispositionMessage(out string? message)
        {
            message = "Denied by the policy\r\n";
            return 0;
        }

        public int GetCACertificate(int exchangeCertificate, string config, int flags, out string? certificate) =>
            throw new NotSupportedException();

        public int GetCertificate(int flags, out string? certificate)
        {
            // AD CS adds line breaks.
            certificate = "AQ\r\nID\r\n";
            return CertificateError;
        }
    }
}

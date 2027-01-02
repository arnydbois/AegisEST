//===============================================================================================================
// Name        : AdcsTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests on a real AD CS authority.
// Description : DANGER: they change the settings of the authority and stop it. They only run where
//               AEGISEST_DISPOSABLE_ADCS names an authority installed for them, as in the "adcs" job of GitHub
//               Actions.
//===============================================================================================================

using System.Diagnostics;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.CA.ADCS;
using AegisEST.CrlPublisher;
using AegisEST.Installation;
using AegisEST.Security;
using AegisEST.Tests.Unit;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>
/// Tests on a real AD CS authority. DANGER: they change its settings and stop it. They only run where the variable
/// AEGISEST_DISPOSABLE_ADCS names an authority installed for them, on the same computer.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AdcsTests : IAsyncDisposable
{
    private static readonly string? Authority = Environment.GetEnvironmentVariable("AEGISEST_DISPOSABLE_ADCS");

    private readonly Programs _programs = new();
    private readonly ECDsa _key = World.NewKey();

    public AdcsTests() => Assert.SkipWhen(string.IsNullOrEmpty(Authority), "Needs a disposable AD CS authority.");

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        _key.Dispose();
        await _programs.DisposeAsync();
    }

    [Fact]
    public async Task Request_held_by_the_authority_is_issued_after_approval()
    {
        await Decide(Decision.Hold);
        using var issuer = Issuer();
        var correlation = Guid.NewGuid();
        var pending = Assert.IsType<AuthorityOutcome.Pending>(
            await issuer.SubmitAsync(new(Request(_key), "Device", correlation), Cancellation));
        Assert.Equal(pending, await issuer.RetrieveAsync(pending.Request, Cancellation));

        // The authority keeps the enrollment identifier, so that a lost answer can be found again.
        var row = await Certutil("-view", "-restrict", $"RequestId={pending.Request.Value}", "-out", "RequestAttributes");
        Assert.Contains(correlation.ToString(), row, StringComparison.OrdinalIgnoreCase);

        await Certutil("-resubmit", pending.Request.Value);
        var issued = Assert.IsType<AuthorityOutcome.Issued>(await issuer.RetrieveAsync(pending.Request, Cancellation));
        using var certificate = X509CertificateLoader.LoadCertificate(issued.Certificate);
        Assert.Equal(_key.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public async Task Refusal_gives_the_reason_of_the_authority()
    {
        await Decide(Decision.Hold);
        using var issuer = Issuer();
        var pending = Assert.IsType<AuthorityOutcome.Pending>(
            await issuer.SubmitAsync(new(Request(_key), "Device", Guid.NewGuid()), Cancellation));
        await Certutil("-deny", pending.Request.Value);
        var denied = Assert.IsType<AuthorityOutcome.Denied>(await issuer.RetrieveAsync(pending.Request, Cancellation));
        TestContext.Current.TestOutputHelper!.WriteLine(denied.Reason);

        await Decide(Decision.Refuse);
        denied = Assert.IsType<AuthorityOutcome.Denied>(
            await issuer.SubmitAsync(new(Request(_key), "Device", Guid.NewGuid()), Cancellation));
        TestContext.Current.TestOutputHelper!.WriteLine(denied.Reason);
    }

    [Fact]
    public async Task Stopped_or_missing_authority_receives_nothing()
    {
        using var missing = new AdcsIssuer("missing.invalid\\Lab", NullLogger<AdcsIssuer>.Instance);
        Assert.Equal(
            new AuthorityOutcome.Unavailable(false),
            await missing.SubmitAsync(new(Request(_key), "Device", Guid.NewGuid()), Cancellation));

        await Run("net", "stop", "certsvc");
        try
        {
            using var issuer = Issuer();
            Assert.Equal(
                new AuthorityOutcome.Unavailable(false),
                await issuer.SubmitAsync(new(Request(_key), "Device", Guid.NewGuid()), Cancellation));
        }
        finally
        {
            await Run("net", "start", "certsvc");
        }
    }

    [Fact]
    public async Task Device_enrolls_renews_and_is_refused_once_revoked()
    {
        await Decide(Decision.Issue);
        await Certutil("-f", "-ca.cert", _programs.In("ca.der"));
        using var authority = X509CertificateLoader.LoadCertificateFromFile(_programs.In("ca.der"));
        await File.WriteAllTextAsync(_programs.In("ca.pem"), authority.ExportCertificatePem(), Cancellation);
        await PublishCrl();
        Assert.Equal(0, (await _programs.Import(Programs.Inventory)).Code);
        var control = await _programs.StartControl(_programs.In("ca.crl"));
        var address = await _programs.StartGateway(adcs: Authority);

        using var client = _programs.Client(address);
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", Request(_key), await _programs.Open()), Cancellation);
        Assert.True(response.StatusCode == HttpStatusCode.OK, await Explain());
        using var first = await _programs.Identity(_key);
        using var renewing = _programs.Client(address, first);
        using var newKey = World.NewKey();
        Assert.Equal(HttpStatusCode.OK, await Programs.Renew(renewing, Request(newKey)));

        // In particular, the authority starts the validity a little in the past.
        Assert.Empty(await _programs.Read(s => s.ListAlerts()));

        // Revoked in AD CS, and seen through its CRL only.
        using var second = await _programs.Identity(newKey);
        await Certutil("-revoke", second.SerialNumber, "4");
        await PublishCrl();
        await control.DisposeAsync();
        await _programs.StartControl(_programs.In("ca.crl"));
        using var revoked = _programs.Client(address, second);
        using var lastKey = World.NewKey();
        Assert.Equal(HttpStatusCode.Forbidden, await Programs.Renew(revoked, Request(lastKey)));
    }

    [Fact]
    public async Task Banned_device_has_its_certificate_revoked_by_the_authority_and_published()
    {
        await Decide(Decision.Issue);
        await Certutil("-f", "-ca.cert", _programs.In("ca.der"));
        using var authority = X509CertificateLoader.LoadCertificateFromFile(_programs.In("ca.der"));
        await File.WriteAllTextAsync(_programs.In("ca.pem"), authority.ExportCertificatePem(), Cancellation);
        await PublishCrl();
        Assert.Equal(0, (await _programs.Import(Programs.Inventory)).Code);
        _programs.Revoking = new() { Adcs = Authority! };
        var control = await _programs.StartControl(_programs.In("ca.crl"));
        using var client = _programs.Client(await _programs.StartGateway(adcs: Authority));
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", Request(_key), await _programs.Open()), Cancellation);
        Assert.True(response.StatusCode == HttpStatusCode.OK, await Explain());
        using var identity = await _programs.Identity(_key);

        Assert.Equal(0, (await Programs.Command("ban", _programs.Database, "sw-lab-01", "stolen")).Code);
        await WaitForStatus("revoked, not seen in a CRL yet");
        var row = await Certutil("-view", "-restrict", $"SerialNumber={identity.SerialNumber}", "-out", "Disposition");
        Assert.Contains("0x15", row, StringComparison.Ordinal); // Revoked

        // Seen as soon as the program has read the next CRL.
        await PublishCrl();
        await control.DisposeAsync();
        await _programs.StartControl(_programs.In("ca.crl"));
        await WaitForStatus("revoked, seen in the CRL");

        // The same revocation can be asked for again, after a lost answer for example.
        Assert.Null(await new AdcsRevoker(Authority!).RevokeAsync(identity.RawData, Cancellation));

        // An authority that does not know the certificate, or does not answer, is a failure.
        using var lab = new LabAuthority(TimeProvider.System);
        TestContext.Current.TestOutputHelper!.WriteLine(
            Assert.IsType<string>(await new AdcsRevoker(Authority!).RevokeAsync(lab.Chain[0], Cancellation)));
        TestContext.Current.TestOutputHelper!.WriteLine(Assert.IsType<string>(
            await new AdcsRevoker("missing.invalid\\Lab").RevokeAsync(identity.RawData, Cancellation)));
    }

    [Fact]
    public async Task Publisher_completes_a_ban_without_any_other_action()
    {
        await Decide(Decision.Issue);
        await Certutil("-f", "-ca.cert", _programs.In("ca.der"));
        using var authority = X509CertificateLoader.LoadCertificateFromFile(_programs.In("ca.der"));
        await File.WriteAllTextAsync(_programs.In("ca.pem"), authority.ExportCertificatePem(), Cancellation);
        await PublishCrl();
        Assert.Equal(0, (await _programs.Import(Programs.Inventory)).Code);
        var published = Path.Combine(
            Environment.SystemDirectory, "CertSrv", "CertEnroll", Authority!.Split('\\')[1] + ".crl");
        _programs.Revoking = new() { Adcs = Authority };
        await _programs.StartControl(published);
        using var client = _programs.Client(await _programs.StartGateway(adcs: Authority));
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", Request(_key), await _programs.Open()), Cancellation);
        Assert.True(response.StatusCode == HttpStatusCode.OK, await Explain());

        using var publisher = PublisherHost.Build(new() { Authority = new() { Adcs = Authority } });
        await publisher.StartAsync(Cancellation);
        Assert.Equal(0, (await Programs.Command("ban", _programs.Database, "sw-lab-01", "stolen")).Code);
        await WaitForStatus("revoked, seen in the CRL", TimeSpan.FromMinutes(3));

        // Everything is published now, so another round finds nothing to do.
        var last = await File.ReadAllBytesAsync(published, Cancellation);
        var adapter = new AdcsCrlPublisher(Authority);
        Assert.Equal(last, await adapter.ReadCrlAsync(Cancellation));
        using var publication = new CrlPublication(adapter, TimeProvider.System, NullLogger<CrlPublication>.Instance);
        await publication.RunOnceAsync(Cancellation);
        Assert.Equal(last, await adapter.ReadCrlAsync(Cancellation));
        await publisher.StopAsync(Cancellation);
    }

    [Theory]
    [InlineData("ECDSA", 384)]
    [InlineData("RSA", 3072)]
    public async Task Assistant_obtains_the_certificate_of_the_server(string algorithm, int size)
    {
        // This authority has no template, and ignores the one of the request.
        await Decide(Decision.Issue);
        var template = new ServerTemplate("WebServer", "Web server", algorithm, size);
        var thumbprint = CertificateEnrollment.Request(Authority!, template, "est.example.com");
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        using var certificate = Assert.Single(store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false));
        try
        {
            Assert.Equal(["est.example.com"], Assert.Single(ServerCertificates.List(), c => c.Thumbprint == thumbprint).Names);
            using AsymmetricAlgorithm key = certificate.GetECDsaPrivateKey() ?? (AsymmetricAlgorithm)certificate.GetRSAPrivateKey()!;
            Assert.Equal(size, key.KeySize);
            Assert.ThrowsAny<CryptographicException>(key.ExportPkcs8PrivateKey);

            // The installation then gives the key to the account of the service.
            var account = new System.Security.Principal.SecurityIdentifier("S-1-5-19");
            WindowsRights.AllowKey(thumbprint, account);
            Assert.True(WindowsRights.IsKeyAllowed(thumbprint, account));
        }
        finally
        {
            store.Remove(certificate);
        }
    }

    [Fact]
    public async Task Assistant_gives_the_reason_of_a_refusal_and_keeps_no_key()
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Crypto", "Keys");
        var before = Directory.GetFiles(folder).Order();
        var template = new ServerTemplate("WebServer", "Web server", "ECDSA", 384);
        await Decide(Decision.Refuse);
        Fails(Authority!);
        await Decide(Decision.Hold);
        Fails(Authority!);
        Fails("missing.invalid\\Lab");
        Assert.Equal(before, Directory.GetFiles(folder).Order());

        void Fails(string authority) => TestContext.Current.TestOutputHelper!.WriteLine(
            Assert.Throws<InvalidDataException>(() => CertificateEnrollment.Request(authority, template, "est.example.com")).Message);
    }

    [Fact]
    public async Task Reading_often_leaves_no_session_open_on_the_authority()
    {
        using var issuer = Issuer();
        await Decide(Decision.Issue);
        await issuer.SubmitAsync(new(Request(_key), "Device", Guid.NewGuid()), Cancellation);

        // AD CS accepts a limited number of sessions, 100 by default.
        var (reader, publisher) = (new AdcsReader(Authority!), new AdcsCrlPublisher(Authority!));
        for (var i = 0; i < 150; i++)
        {
            Assert.NotEmpty(await reader.ListCertificatesAsync(null, Cancellation));
            await publisher.ListRevokedAsync(DateTimeOffset.UtcNow.AddDays(-7), Cancellation);
        }
    }

    [Fact]
    public async Task Records_give_the_result_of_each_request()
    {
        var start = DateTimeOffset.UtcNow;
        var reader = new AdcsReader(Authority!);
        using var issuer = Issuer();
        async Task<AuthorityRecord> Find(Guid id) =>
            Assert.Single(await reader.ListRequestsAsync(start, Cancellation), r => r.CorrelationId == id);

        await Decide(Decision.Hold);
        var (held, refused, accepted) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var pending = Assert.IsType<AuthorityOutcome.Pending>(
            await issuer.SubmitAsync(new(Request(_key), "Device", held), Cancellation)).Request;
        Assert.Equal((pending, AuthorityRecordState.Pending), ((await Find(held)).Request, (await Find(held)).State));
        Assert.Equal(new AuthorityOutcome.Pending(pending), await reader.ReadAsync(pending, Cancellation));

        await Decide(Decision.Refuse);
        await issuer.SubmitAsync(new(Request(_key), "Device", refused), Cancellation);
        var record = await Find(refused);
        Assert.Equal(AuthorityRecordState.Refused, record.State);
        TestContext.Current.TestOutputHelper!.WriteLine(
            Assert.IsType<AuthorityOutcome.Denied>(await reader.ReadAsync(record.Request, Cancellation)).Reason);

        await Decide(Decision.Issue);
        var issued = Assert.IsType<AuthorityOutcome.Issued>(
            await issuer.SubmitAsync(new(Request(_key), "Device", accepted), Cancellation));
        using var certificate = X509CertificateLoader.LoadCertificate(issued.Certificate);
        record = await Find(accepted);
        TestContext.Current.TestOutputHelper!.WriteLine(record.ToString());
        Assert.Equal((issued.Request, AuthorityRecordState.Issued), (record.Request, record.State));
        Assert.Equal(certificate.SerialNumber, record.SerialNumber, ignoreCase: true);
        Assert.Equal(World.Dns, record.CommonName);
        Assert.Contains(Environment.UserName, record.Requester, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), record.NotAfter!.Value.UtcDateTime, TimeSpan.FromDays(1));
        Assert.Equal(
            issued.Certificate,
            Assert.IsType<AuthorityOutcome.Issued>(await reader.ReadAsync(record.Request, Cancellation)).Certificate);

        foreach (var since in new DateTimeOffset?[] { null, start })
        {
            var certificates = await reader.ListCertificatesAsync(since, Cancellation);
            Assert.Contains(record, certificates);
            Assert.DoesNotContain(certificates, c => c.CorrelationId == held || c.CorrelationId == refused);
        }

        Assert.Empty(await reader.ListRequestsAsync(start.AddDays(3), Cancellation));
        await Certutil("-revoke", certificate.SerialNumber, "4");
        Assert.Equal(AuthorityRecordState.Revoked, (await Find(accepted)).State);
        Assert.IsType<AuthorityOutcome.Denied>(await reader.ReadAsync(record.Request, Cancellation));
    }

    private async Task WaitForStatus(string expected, TimeSpan? longest = null)
    {
        var output = "";
        var end = DateTime.UtcNow + (longest ?? TimeSpan.FromSeconds(30));
        while (DateTime.UtcNow < end)
        {
            (_, output, _) = await Programs.Command("status", _programs.Database, "sw-lab-01");
            if (output.Contains(expected, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(500, Cancellation);
        }

        Assert.Fail(output);
    }

    private async Task<string> Explain() => string.Join('\n', await _programs.Read(
        s => s.ListAlerts().Select(a => a.ToString()).Concat(
            s.Context.Enrollments.Select(e => $"{e.State} {e.Detail}").AsEnumerable()).ToList()));

    private enum Decision
    {
        /// <summary>Default of a standalone authority: held first, then issued once approved.</summary>
        Hold = 0x101,

        Issue = 1,

        Refuse = 2,
    }

    /// <summary>
    /// Same names as in the other tests. Without a template, a standalone authority takes the usages from the request.
    /// </summary>
    private static byte[] Request(ECDsa key)
    {
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(World.Dns);
        var request = new CertificateRequest(World.Subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new(Oids.ServerAuthentication), new(Oids.ClientAuthentication)], false));
        return request.CreateSigningRequest();
    }

    private static AdcsIssuer Issuer() => new(Authority!, NullLogger<AdcsIssuer>.Instance);

    private static async Task Decide(Decision decision)
    {
        await Certutil("-setreg", "policy\\RequestDisposition", ((int)decision).ToString(System.Globalization.CultureInfo.InvariantCulture));
        await Run("net", "stop", "certsvc");
        await Run("net", "start", "certsvc");

        // The service accepts calls a little after it has started.
        for (var attempt = 0; attempt < 30; attempt++)
        {
            if ((await Start("certutil", "-ping")).Code == 0)
            {
                return;
            }

            await Task.Delay(500, Cancellation);
        }

        Assert.Fail("The authority did not start.");
    }

    private async Task PublishCrl()
    {
        await Certutil("-CRL");
        await Certutil("-f", "-GetCRL", _programs.In("ca.crl"));
    }

    private static Task<string> Certutil(params string[] arguments) => Run("certutil", arguments);

    private static async Task<string> Run(string program, params string[] arguments)
    {
        var (code, output) = await Start(program, arguments);
        Assert.True(code == 0, $"{program} {string.Join(' ', arguments)}\n{output}");
        return output;
    }

    private static async Task<(int Code, string Output)> Start(string program, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true })!;
        var output = await process.StandardOutput.ReadToEndAsync(Cancellation);
        await process.WaitForExitAsync(Cancellation);
        return (process.ExitCode, output);
    }
}

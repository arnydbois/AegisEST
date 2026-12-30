//===============================================================================================================
// Name        : AdministrationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the administration API.
// Description : Identities, roles, protection against other sites, operations, errors, published description and
//               configuration.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AdministrationTests
//===============================================================================================================

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>The administration API, over HTTPS, on a real database.</summary>
public sealed partial class AdministrationTests : IAsyncLifetime
{
    private readonly Programs _programs = new();
    private readonly Dictionary<string, X509Certificate2> _identities = [];
    private readonly AuthorityMonitor _monitor = new(["http://pki.example.com/lab.crl"], canRevoke: true, canReadRecords: true);
    private readonly AuthorityRecords _records = new();
    private readonly LabServices _services = new();
    private SqliteStore _store = null!;
    private WebApplication _application = null!;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private AdministrationOptions Options => new()
    {
        Listen = "127.0.0.1:0",
        Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
        Clients =
        [
            Known("reader", Role.Reader), Known("operator", Role.Operator), Known("administrator", Role.Administrator),
            Known("both", Role.Operator, Role.Administrator),
        ],
    };

    private Uri Address => new(new Uri(_application.Urls.Single()), "/api/v1/");

    public async ValueTask InitializeAsync()
    {
        foreach (var name in new[] { "reader", "operator", "administrator", "both", "stranger" })
        {
            using var key = World.NewKey();
            using var issued = X509CertificateLoader.LoadCertificate(
                _programs.Authority.Issue(World.Request(key, $"CN={name}", name)).Certificate);
            using var joined = issued.CopyWithPrivateKey(key);
            _identities[name] = X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
        }

        await _programs.Import(Programs.Inventory);
        _store = SqliteStore.Open(_programs.Database, TimeProvider.System);
        _application = Build(Options);
        await _application.StartAsync(Cancellation);
    }

    public async ValueTask DisposeAsync()
    {
        await _application.DisposeAsync();
        _store.Dispose();
        await _programs.DisposeAsync();
        foreach (var identity in _identities.Values)
        {
            identity.Dispose();
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("stranger")]
    public async Task Everything_requires_an_identity(string? name)
    {
        var routes = Routes().ToList();
        Assert.True(routes.Count >= 10);
        foreach (var (method, path) in routes)
        {
            Assert.Equal((HttpStatusCode.Unauthorized, "authentication-required"), await Error(name, method, path));
        }
    }

    [Fact]
    public async Task Operators_change_devices_and_administrators_change_profiles()
    {
        foreach (var (method, path) in Routes().Where(r => r.Method != HttpMethod.Get))
        {
            if (path == "issuance/stop")
            {
                // In an emergency, either role is enough.
                Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Error("reader", method, path));
                continue;
            }

            var other = path.StartsWith("profiles", StringComparison.Ordinal) || path is "issuance/resume" or "services/gateway/restart" or "backup" || path.StartsWith("settings", StringComparison.Ordinal) ? "operator" : "administrator";
            Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Error("reader", method, path));
            Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Error(other, method, path));
        }

        Assert.Equal(DeviceState.Authorized, (await _store.ChangeAsync(s => s.FindDevice("sw-lab-01"), Cancellation))!.State);
        Assert.Equal(HttpStatusCode.OK, (await Send("both", HttpMethod.Post, "devices/sw-lab-01/disable")).StatusCode);
    }

    [Fact]
    public async Task Expired_certificate_gives_no_identity()
    {
        await using var later = Build(Options, new Clock { Now = DateTimeOffset.UtcNow.AddYears(5) });
        await later.StartAsync(Cancellation);
        using var client = _programs.Client(new(later.Urls.Single()), _identities["reader"]);
        Assert.Equal(
            (HttpStatusCode.Unauthorized, "authentication-required"),
            await Read(await client.GetAsync("/api/v1/me", Cancellation)));
    }

    [Fact]
    public async Task Caller_can_see_its_roles()
    {
        var me = await Get("both", "me");
        Assert.Equal("certificate:both", me.GetProperty("name").GetString());
        Assert.Equal(["operator", "administrator"], me.GetProperty("roles").EnumerateArray().Select(r => r.GetString()));
    }

    [Fact]
    public async Task Request_from_another_site_is_refused()
    {
        // A browser cannot add this header to a request to another site without asking, and nothing here says yes.
        using var client = Client("operator");
        var response = await client.PostAsJsonAsync("devices/sw-lab-01/ban", new { reason = "x" }, Cancellation);
        Assert.Equal((HttpStatusCode.BadRequest, "header-missing"), await Read(response));
        using var question = new HttpRequestMessage(HttpMethod.Options, "devices/sw-lab-01/ban");
        question.Headers.Add("Origin", "https://other.example.com");
        question.Headers.Add("Access-Control-Request-Method", "POST");
        question.Headers.Add("Access-Control-Request-Headers", "aegisest-request");
        var answer = await client.SendAsync(question, Cancellation);
        Assert.False(answer.IsSuccessStatusCode);
        Assert.DoesNotContain(answer.Headers, h => h.Key.StartsWith("Access-Control", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Devices_are_listed_by_page()
    {
        await _store.ChangeAsync(
            s =>
            {
                s.Save(new Device(Guid.NewGuid(), "ap-01"));
                s.Save(new Device(Guid.NewGuid(), "SW-lab-02") { State = DeviceState.Banned, StateReason = "volé" });
                return 0;
            },
            Cancellation);
        var page = await Get("reader", "devices?limit=2");
        Assert.Equal(["ap-01", "sw-lab-01"], Names(page));
        Assert.Equal(3, page.GetProperty("total").GetInt32());
        Assert.Equal(["web"], page.GetProperty("devices")[1].GetProperty("profiles").EnumerateArray().Select(p => p.GetString()));
        page = await Get("reader", "devices?limit=2&after=sw-lab-01");
        var last = Assert.Single(page.GetProperty("devices").EnumerateArray());
        Assert.Equal("banned", last.GetProperty("state").GetString());
        Assert.Equal("volé", last.GetProperty("stateReason").GetString());

        Assert.Equal(["sw-lab-01", "SW-lab-02"], Names(await Get("reader", "devices?search=Lab")));
        Assert.Equal(["SW-lab-02"], Names(await Get("reader", "devices?state=banned")));
        Assert.Empty(Names(await Get("reader", "devices?search=%25")));
        foreach (var wrong in new[] { "limit=0", "limit=501", "limit=x", "state=x" })
        {
            Assert.Equal((HttpStatusCode.BadRequest, "invalid-request"), await Error("reader", HttpMethod.Get, $"devices?{wrong}"));
        }
    }

    [Fact]
    public async Task Code_enrolls_the_device_and_the_ban_follows_its_certificate()
    {
        var response = await Send("operator", HttpMethod.Post, "devices/sw-lab-01/enrollments", new { profile = "web" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.True(response.Headers.CacheControl!.NoStore);
        var opened = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        Assert.Equal("sw-lab-01", opened.GetProperty("userName").GetString());
        Assert.InRange(opened.GetProperty("expiresAt").GetDateTimeOffset(), DateTimeOffset.UtcNow.AddHours(23), DateTimeOffset.UtcNow.AddHours(25));
        var waiting = Assert.Single((await Get("reader", "devices/sw-lab-01")).GetProperty("openEnrollments").EnumerateArray());
        Assert.Equal("web", waiting.GetProperty("profile").GetString());

        // The code is only in the answer.
        var code = opened.GetProperty("code").GetString()!;
        Assert.DoesNotContain(code, (await Get("reader", "devices/sw-lab-01")).GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain(code, (await Get("reader", "audit-events")).GetRawText(), StringComparison.Ordinal);

        _programs.Channel = _programs.Channel with { Address = _programs.Channel.Address + "2" };
        await _programs.StartControl();
        var gateway = await _programs.StartGateway();
        using var key = World.NewKey();
        using var device = _programs.Client(gateway);
        Assert.True((await device.SendAsync(Programs.Post("simpleenroll", World.Request(key), code), Cancellation)).IsSuccessStatusCode);

        var found = await Get("reader", "devices/SW-LAB-01");
        Assert.Empty(found.GetProperty("openEnrollments").EnumerateArray());
        var certificate = Assert.Single(found.GetProperty("certificates").EnumerateArray());
        Assert.Equal("active", certificate.GetProperty("state").GetString());
        using var identity = await _programs.Identity(key);
        Assert.Equal(identity.SerialNumber, certificate.GetProperty("serialNumber").GetString());
        Assert.Equal(identity.SubjectName.Decode(X500DistinguishedNameFlags.None), certificate.GetProperty("subject").GetString());
        Assert.Equal(identity.IssuerName.Decode(X500DistinguishedNameFlags.None), certificate.GetProperty("issuer").GetString());
        Assert.Equal(["sw-lab-01.example.com"], certificate.GetProperty("names").EnumerateArray().Select(n => n.GetString()));
        Assert.Equal(identity.GetCertHashString(HashAlgorithmName.SHA256), certificate.GetProperty("fingerprint").GetString());
        Assert.Equal(identity.Thumbprint, certificate.GetProperty("sha1Fingerprint").GetString());
        Assert.Equal(identity.ExportCertificatePem() + "\n", certificate.GetProperty("pem").GetString());
        Assert.Equal(
            certificate.GetProperty("notAfter").GetDateTimeOffset(),
            (await Get("reader", "devices")).GetProperty("devices")[0].GetProperty("firstExpiry").GetDateTimeOffset());

        response = await Send("operator", HttpMethod.Post, "devices/sw-lab-01/ban", new { reason = "stolen" });
        Assert.Equal(1, (await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("certificatesToRevoke").GetInt32());
        found = await Get("reader", "devices/sw-lab-01");
        Assert.Equal(("banned", "stolen"), (found.GetProperty("state").GetString(), found.GetProperty("stateReason").GetString()));
        Assert.Equal("revoking", found.GetProperty("certificates")[0].GetProperty("state").GetString());
    }

    [Fact]
    public async Task Changes_are_recorded_with_the_caller_and_its_address()
    {
        foreach (var action in new[] { "disable", "enable", "ban", "reinstate" })
        {
            var response = await Send("operator", HttpMethod.Post, $"devices/sw-lab-01/{action}", action == "ban" ? new { reason = "x" } : null);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            if (action != "ban")
            {
                Assert.Equal("sw-lab-01", (await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("name").GetString());
            }
        }

        var events = await _programs.Read(s => s.ListAuditEvents(last: 4));
        Assert.Equal(
            [AuditAction.DeviceDisabled, AuditAction.DeviceEnabled, AuditAction.DeviceBanned, AuditAction.DeviceReinstated],
            events.Select(e => e.Entry.Action));
        Assert.All(events, e => Assert.Equal(
            (AuditAuthorKind.Operator, "certificate:operator", "127.0.0.1"),
            (e.Entry.Author.Kind, e.Entry.Author.Name, e.Entry.Source)));
        Assert.True(AuditChain.Check(await _programs.Read(s => s.ListAuditEvents())).IsIntact);
    }

    [Fact]
    public async Task Audit_log_is_read_from_the_end()
    {
        var page = await Get("reader", "audit-events?limit=2");
        Assert.Equal([5, 4], Numbers(page));
        Assert.Equal("authorizationSaved", page.GetProperty("events")[0].GetProperty("action").GetString());
        Assert.Equal([3, 2, 1], Numbers(await Get("reader", "audit-events?before=4")));
        Assert.Equal([5, 4], Numbers(await Get("reader", "audit-events?device=SW-LAB-01")));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-device"), await Error("reader", HttpMethod.Get, "audit-events?device=other"));

        static IEnumerable<int> Numbers(JsonElement page) =>
            page.GetProperty("events").EnumerateArray().Select(e => e.GetProperty("sequence").GetInt32());
    }

    [Fact]
    public async Task Late_renewals_and_unknown_certificates_are_listed()
    {
        var now = DateTimeOffset.UtcNow;
        await _store.ChangeAsync(
            s =>
            {
                s.Save(new UnknownCertificate("1A", UnknownCertificateKind.NotApproved, "12", "LAB\\est-gateway$", now.AddDays(1), now)
                {
                    CommonName = "other.example.com",
                });
                using var key = World.NewKey();
                _programs.Authority.Validity = TimeSpan.FromMinutes(1);
                using var issued = X509CertificateLoader.LoadCertificate(_programs.Authority.Issue(World.Request(key)).Certificate);
                var device = s.FindDevice("sw-lab-01")!;
                var hash = Convert.ToHexString(SHA256.HashData(issued.RawData));
                s.Save(new DeviceKey(hash, device.Id, now));
                s.Save(new CertificateRecord(hash, issued.RawData, device.Id, "web", hash, now.AddDays(-10), now.AddDays(1), CertificateState.Active));
                return 0;
            },
            Cancellation);
        var unknown = Assert.Single((await Get("reader", "unknown-certificates")).EnumerateArray());
        Assert.Equal(
            ("1A", "notApproved", "other.example.com"),
            (unknown.GetProperty("serialNumber").GetString(), unknown.GetProperty("kind").GetString(), unknown.GetProperty("commonName").GetString()));
        var late = Assert.Single((await Get("reader", "late-renewals")).EnumerateArray());
        Assert.Equal(("sw-lab-01", "web"), (late.GetProperty("device").GetString(), late.GetProperty("profile").GetString()));
    }

    [Fact]
    public async Task Unknown_certificate_is_linked_to_a_device_and_leaves_the_list()
    {
        var serial = await AddUnknown("12");
        var response = await Link("sw-lab-01", serial);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var device = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        var linked = Assert.Single(device.GetProperty("certificates").EnumerateArray());
        Assert.Equal(
            (serial, "", "linked"),
            (linked.GetProperty("serialNumber").GetString()!.TrimStart('0'), linked.GetProperty("profile").GetString(), linked.GetProperty("state").GetString()));
        Assert.Empty((await Get("reader", "unknown-certificates")).EnumerateArray());
        var recorded = (await Get("reader", "audit-events")).GetProperty("events")[0];
        Assert.Equal(
            ("certificateLinked", "certificate:operator", "sw-lab-01", serial, @"Request 12 of LAB\alice"),
            (recorded.GetProperty("action").GetString(), recorded.GetProperty("authorName").GetString(),
                recorded.GetProperty("device").GetString(), recorded.GetProperty("serialNumber").GetString()!.TrimStart('0'),
                recorded.GetProperty("detail").GetString()));

        // A ban now includes it.
        var ban = await Send("operator", HttpMethod.Post, "devices/sw-lab-01/ban", new { reason = "stolen" });
        Assert.Equal(1, (await ban.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("certificatesToRevoke").GetInt32());
        Assert.Equal((HttpStatusCode.NotFound, "unknown-certificate"), await Read(await Link("sw-lab-01", serial)));
    }

    [Fact]
    public async Task Certificate_that_cannot_be_linked_stays_in_the_list()
    {
        var serial = await AddUnknown("12");
        Assert.Equal((HttpStatusCode.NotFound, "unknown-device"), await Read(await Link("other", serial)));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-certificate"), await Read(await Link("sw-lab-01", "1A")));

        // The authority does not answer, in the two ways that this can be reported.
        _records.Outcome = _ => throw new InvalidOperationException("The authority is stopped.");
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "authority-unavailable"), await Read(await Link("sw-lab-01", serial)));
        _records.Outcome = _ => new AuthorityOutcome.Unavailable(false);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "authority-unavailable"), await Read(await Link("sw-lab-01", serial)));

        // Revoked since the last comparison, or another certificate under the same number of request.
        _records.Outcome = _ => new AuthorityOutcome.Denied("revoked");
        Assert.Equal((HttpStatusCode.NotFound, "unknown-certificate"), await Read(await Link("sw-lab-01", serial)));
        using var key = World.NewKey();
        var other = _programs.Authority.Issue(World.Request(key)).Certificate;
        _records.Outcome = id => new AuthorityOutcome.Issued(other, id);
        Assert.Equal((HttpStatusCode.NotFound, "unknown-certificate"), await Read(await Link("sw-lab-01", serial)));
        Assert.Single((await Get("reader", "unknown-certificates")).EnumerateArray());
        Assert.Empty((await Get("reader", "devices/sw-lab-01")).GetProperty("certificates").EnumerateArray());
    }

    [Fact]
    public async Task Certificate_with_the_key_of_another_device_is_not_linked()
    {
        using var key = World.NewKey();
        Assert.Equal(HttpStatusCode.OK, (await Link("sw-lab-01", await AddUnknown("12", key))).StatusCode);
        await Send("operator", HttpMethod.Post, "devices", new { name = "sw-lab-02" });
        var serial = await AddUnknown("13", key);
        Assert.Equal((HttpStatusCode.Conflict, "certificate-in-use"), await Read(await Link("sw-lab-02", serial)));
        Assert.Single((await Get("reader", "unknown-certificates")).EnumerateArray());
    }

    [Theory]
    [InlineData("GET", "devices/other", null, 404, "unknown-device")]
    [InlineData("POST", "devices/other/disable", null, 404, "unknown-device")]
    [InlineData("POST", "devices/other/enrollments", """{"profile":"web"}""", 404, "unknown-device")]
    [InlineData("POST", "devices/sw-lab-01/enable", null, 409, "wrong-state")]
    [InlineData("POST", "devices/sw-lab-01/reinstate", null, 409, "wrong-state")]
    [InlineData("POST", "devices/sw-lab-01/enrollments", """{"profile":"other"}""", 409, "enrollment-not-possible")]
    [InlineData("POST", "devices/sw-lab-01/enrollments", """{}""", 400, "invalid-request")]
    [InlineData("POST", "devices/sw-lab-01/ban", """{"reason":" "}""", 400, "invalid-request")]
    [InlineData("POST", "devices/sw-lab-01/ban", """{"reason":"x","other":1}""", 400, "invalid-request")]
    [InlineData("POST", "devices/sw-lab-01/ban", "{", 400, "invalid-request")]
    [InlineData("POST", "devices/sw-lab-01/ban", null, 400, "invalid-request")]
    [InlineData("GET", "other", null, 404, "not-found")]
    [InlineData("DELETE", "devices/sw-lab-01", null, 405, "method-not-allowed")]
    public async Task Problem_has_a_stable_code(string method, string path, string? content, int status, string code)
    {
        using var request = new HttpRequestMessage(new(method), path);
        request.Headers.Add("AegisEST-Request", "1");
        request.Content = content is null ? null : new StringContent(content, new System.Net.Http.Headers.MediaTypeHeaderValue("application/json"));
        using var client = Client("operator");
        var response = await client.SendAsync(request, Cancellation);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType!.MediaType);
        Assert.Equal(((HttpStatusCode)status, code), await Read(response));
        Assert.Equal(5, (await _programs.Read(s => s.ListAuditEvents())).Count);
    }

    [Fact]
    public async Task Reason_has_a_limit()
    {
        Assert.Equal((HttpStatusCode.BadRequest, "invalid-request"), await Read(
            await Send("operator", HttpMethod.Post, "devices/sw-lab-01/ban", new { reason = new string('x', 501) })));
        var response = await Send("operator", HttpMethod.Post, "devices/sw-lab-01/ban", new { reason = new string('x', 100_000) });
        Assert.Equal((HttpStatusCode.RequestEntityTooLarge, "request-too-large"), await Read(response));
    }

    [Fact]
    public async Task Description_is_the_published_one()
    {
        using var client = Client("reader");
        var description = (await client.GetStringAsync("openapi.json", Cancellation)).ReplaceLineEndings("\n").TrimEnd() + "\n";
        var published = Path.Combine(AppContext.BaseDirectory, "api", "openapi.json");
        if (Environment.GetEnvironmentVariable("AEGISEST_WRITE_OPENAPI") is { Length: > 0 } target)
        {
            await File.WriteAllTextAsync(target, description, Cancellation);
        }

        // A summary on several lines would give a different text on Windows, where the line ends differ.
        Assert.DoesNotContain("\\n", description);
        Assert.Equal((await File.ReadAllTextAsync(published, Cancellation)).ReplaceLineEndings("\n"), description);
    }

    [Fact]
    public async Task State_of_the_authority_shows_what_is_not_finished()
    {
        var now = DateTimeOffset.UtcNow;
        _monitor.AcceptCrl("http://pki.example.com/lab.crl", now, "CN=Lab", now.AddDays(-1), now.AddDays(6));
        _monitor.FailRecords("The authority is stopped.");
        using var key = World.NewKey();
        var der = _programs.Authority.Issue(World.Request(key)).Certificate;
        using var parsed = X509CertificateLoader.LoadCertificate(der);
        var thumbprint = Convert.ToHexString(SHA256.HashData(der));
        await _store.ChangeAsync(
            s =>
            {
                s.Save(new CertificateRecord(
                    thumbprint, der, s.FindDevice("sw-lab-01")!.Id, "web", thumbprint, now.AddDays(-1), now.AddDays(9),
                    CertificateState.Revoking)
                { RevocationAttempts = 2, RevocationError = "Access is denied." });
                return 0;
            },
            Cancellation);

        var status = await Get("reader", "authority-status");
        var crl = Assert.Single(status.GetProperty("crls").EnumerateArray());
        Assert.Equal("valid", crl.GetProperty("state").GetString());
        Assert.Equal("CN=Lab", crl.GetProperty("authority").GetString());
        Assert.True(status.GetProperty("canRevoke").GetBoolean());
        Assert.Equal("The authority is stopped.", status.GetProperty("records").GetProperty("problem").GetString());
        var revocation = Assert.Single(status.GetProperty("revocations").EnumerateArray());
        Assert.Equal("sw-lab-01", revocation.GetProperty("device").GetString());
        Assert.Equal(parsed.SerialNumber, revocation.GetProperty("serialNumber").GetString());
        Assert.Equal("revoking", revocation.GetProperty("state").GetString());
        Assert.Equal(2, revocation.GetProperty("attempts").GetInt32());
        Assert.Equal("Access is denied.", revocation.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Operator_stops_the_issuance_and_only_an_administrator_resumes_it()
    {
        Assert.False((await Get("reader", "issuance")).GetProperty("stopped").GetBoolean());
        Assert.Equal((HttpStatusCode.BadRequest, "invalid-request"), await Read(await Send("operator", HttpMethod.Post, "issuance/stop", new { reason = " " })));
        Assert.Equal(HttpStatusCode.OK, (await Send("operator", HttpMethod.Post, "issuance/stop", new { reason = "test" })).StatusCode);
        var state = await Get("reader", "issuance");
        Assert.True(state.GetProperty("stopped").GetBoolean());
        Assert.Equal("test", state.GetProperty("reason").GetString());
        Assert.Equal("certificate:operator", state.GetProperty("stoppedBy").GetString());
        Assert.InRange(state.GetProperty("stoppedAt").GetDateTimeOffset(), DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);

        Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Error("operator", HttpMethod.Post, "issuance/resume"));
        Assert.True((await Get("reader", "issuance")).GetProperty("stopped").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await Send("administrator", HttpMethod.Post, "issuance/resume")).StatusCode);
        Assert.False((await Get("reader", "issuance")).GetProperty("stopped").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await Send("administrator", HttpMethod.Post, "issuance/stop", new { reason = "test" })).StatusCode);
    }

    [Fact]
    public async Task Issuance_is_not_resumed_after_a_restore_before_the_records_were_read()
    {
        await _store.ChangeAsync(s => s.DeclareRestored(new(AuditAuthorKind.Service), DateTimeOffset.UtcNow), Cancellation);
        Assert.Equal("recordsNotRead", (await Get("reader", "issuance")).GetProperty("restore").GetString());
        Assert.Equal((HttpStatusCode.Conflict, "records-not-read"), await Error("administrator", HttpMethod.Post, "issuance/resume"));
        Assert.True((await Get("reader", "issuance")).GetProperty("stopped").GetBoolean());
        await _store.ChangeAsync(
            s =>
            {
                s.SaveIssuanceStop(s.FindIssuanceStop()! with { Restore = RestoreState.RecordsRead });
                return 0;
            },
            Cancellation);
        Assert.Equal(HttpStatusCode.OK, (await Send("administrator", HttpMethod.Post, "issuance/resume")).StatusCode);
    }

    [Fact]
    public async Task Everyone_sees_the_services_and_only_an_administrator_restarts_them()
    {
        var services = (await Get("reader", "services")).EnumerateArray().ToList();
        Assert.Equal(["gateway", "control"], services.Select(s => s.GetProperty("id").GetString()));
        Assert.Equal(["AegisEST.Gateway", "AegisEST.Service"], services.Select(s => s.GetProperty("name").GetString()));
        Assert.Equal(["stopped", "running"], services.Select(s => s.GetProperty("state").GetString()));
        Assert.Equal([true, false], services.Select(s => s.GetProperty("canRestart").GetBoolean()));

        Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Error("operator", HttpMethod.Post, "services/gateway/restart"));
        Assert.Empty(_services.Restarted);
        Assert.Equal(HttpStatusCode.NoContent, (await Send("administrator", HttpMethod.Post, "services/gateway/restart")).StatusCode);
        Assert.Equal([ManagedService.Gateway], _services.Restarted);
        var entry = (await _programs.Read(s => s.ListAuditEvents(last: 1))).Single().Entry;
        Assert.Equal(
            (AuditAction.ServiceRestarted, AuditResult.Success, "certificate:administrator", "AegisEST.Gateway"),
            (entry.Action, entry.Result, entry.Author.Name, entry.Detail));
    }

    [Fact]
    public async Task Restart_that_is_not_possible_is_explained()
    {
        Assert.Equal((HttpStatusCode.NotFound, "unknown-service"), await Error("administrator", HttpMethod.Post, "services/other/restart"));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-service"), await Error("administrator", HttpMethod.Post, "services/0/restart"));
        Assert.Equal((HttpStatusCode.Conflict, "restart-not-possible"), await Error("administrator", HttpMethod.Post, "services/control/restart"));
        Assert.Empty(_services.Restarted);

        _services.Failure = new ServiceRestartException("The service did not start.", new TimeoutException());
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "restart-failed"), await Error("administrator", HttpMethod.Post, "services/gateway/restart"));
        var entry = (await _programs.Read(s => s.ListAuditEvents(last: 1))).Single().Entry;
        Assert.Equal((AuditAction.ServiceRestarted, AuditResult.Failed), (entry.Action, entry.Result));
    }

    [Fact]
    public async Task Administrator_downloads_a_backup_that_can_be_restored()
    {
        var response = await Send("administrator", HttpMethod.Post, "backup");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Matches("^aegisest-[0-9]{14}\\.db$", response.Content.Headers.ContentDisposition!.FileName);
        var entry = (await _programs.Read(s => s.ListAuditEvents(last: 1))).Single().Entry;
        Assert.Equal(
            (AuditAction.DatabaseBackedUp, AuditResult.Success, "certificate:administrator"),
            (entry.Action, entry.Result, entry.Author.Name));

        // Nothing stays on the server, and the copy stops the issuance when it is used.
        await File.WriteAllBytesAsync(_programs.In("copy.db"), await response.Content.ReadAsByteArrayAsync(Cancellation), Cancellation);
        await NothingLeft("*.download*");
        using var copy = SqliteStore.Open(_programs.In("copy.db"), TimeProvider.System);
        Assert.NotNull(await copy.ChangeAsync(s => s.FindDevice("sw-lab-01"), Cancellation));
        Assert.Equal(RestoreState.RecordsNotRead, (await copy.ChangeAsync(s => s.FindIssuanceStop(), Cancellation))!.Restore);
    }

    /// <summary>
    /// Waits until the folder of the database has no such file. The server deletes a file that it sent after its last byte:
    /// the client can have the whole answer a little before.
    /// </summary>
    private async Task NothingLeft(string pattern)
    {
        var folder = Path.GetDirectoryName(_programs.Database)!;
        for (var attempt = 0; attempt < 100 && Directory.GetFiles(folder, pattern).Length > 0; attempt++)
        {
            await Task.Delay(50, Cancellation);
        }

        Assert.Empty(Directory.GetFiles(folder, pattern));
    }

    [Fact]
    public async Task Audit_log_is_checked_and_exported()
    {
        var last = (await _programs.Read(s => s.ListAuditEvents()))[^1];
        var check = await Get("reader", "audit-check");
        Assert.True(check.GetProperty("intact").GetBoolean());
        Assert.Equal(1, check.GetProperty("first").GetInt64());
        Assert.Equal(last.Sequence, check.GetProperty("last").GetInt64());
        Assert.Equal(last.Hash, check.GetProperty("lastHash").GetString());
        Assert.Empty(check.GetProperty("sent").EnumerateArray());

        await _programs.Read(s => s.Context.Database.ExecuteSqlRaw(
            "DROP TRIGGER AuditEvents_NoUpdate; UPDATE AuditEvents SET Detail = 'x' WHERE Sequence = 3"));
        check = await Get("reader", "audit-check");
        Assert.False(check.GetProperty("intact").GetBoolean());
        Assert.Equal(2, check.GetProperty("last").GetInt64());

        // An altered log is exported too: it is evidence.
        var response = await Send("reader", HttpMethod.Get, "audit-export");
        Assert.Matches("^audit-[0-9]{14}\\.jsonl$", response.Content.Headers.ContentDisposition!.FileName);
        var lines = (await response.Content.ReadAsStringAsync(Cancellation)).TrimEnd('\n').Split('\n');
        Assert.Equal(last.Sequence, lines.Length);
        Assert.Equal(last.Hash, JsonDocument.Parse(lines[^1]).RootElement.GetProperty("hash").GetString());
    }

    [Fact]
    public async Task Program_serves_the_api_apart_from_the_channel()
    {
        var control = AegisEST.Service.ControlHost.Build(new()
        {
            Database = _programs.Database,
            Channel = _programs.Channel,
            Administration = Options,
            Crls = [_programs.In("lab.crl")],
            DeltaCrls = [_programs.In("lab+.crl")],
        });
        await using (control)
        {
            await control.StartAsync(Cancellation);
            var address = control.Services.GetRequiredService<AegisEST.Service.AdministrationRun>().Address;
            using var client = _programs.Client(new(address, "/api/v1/"), _identities["reader"]);
            Assert.Equal("certificate:reader", (await client.GetFromJsonAsync<JsonElement>("me", Cancellation)).GetProperty("name").GetString());

            // No authority is configured, and the files of the CRLs do not exist.
            var status = await client.GetFromJsonAsync<JsonElement>("authority-status", Cancellation);
            Assert.False(status.GetProperty("canRevoke").GetBoolean());
            Assert.Equal(JsonValueKind.Null, status.GetProperty("records").ValueKind);
            var crls = status.GetProperty("crls").EnumerateArray().ToList();
            Assert.Equal([false, true], crls.Select(c => c.GetProperty("delta").GetBoolean()));
            Assert.All(crls, c => Assert.True(c.GetProperty("state").GetString() is "notReadYet" or "unavailable"));

            // The messages of the gateway do not exist here, and the API does not exist on the channel.
            using var post = new HttpRequestMessage(HttpMethod.Post, new Uri(address, "/aegisest.channel.Decisions/Begin"));
            post.Headers.Add("AegisEST-Request", "1");
            Assert.Equal(HttpStatusCode.NotFound, (await client.SendAsync(post, Cancellation)).StatusCode);
            Assert.DoesNotContain(Endpoints(control), e => e.RoutePattern.RawText!.Contains("/api/", StringComparison.Ordinal));
            await control.StopAsync(Cancellation);
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("me", Cancellation));
        }
    }

    [Fact]
    public async Task Windows_account_must_use_Kerberos()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows accounts only exist on Windows.");
        await using var application = Build(Options with
        {
            Clients = [],
            Roles = new Dictionary<Role, IReadOnlyList<string>>
            {
                [Role.Reader] = [$"{Environment.UserDomainName}\\{Environment.UserName}"],
            },
        });
        await application.StartAsync(Cancellation);
        var address = new Uri(new Uri(application.Urls.Single()), "/api/v1/me");
        using var anonymous = _programs.Client(address);
        var response = await anonymous.GetAsync(address, Cancellation);
        Assert.Equal((HttpStatusCode.Unauthorized, "authentication-required"), await Read(response));
        Assert.Equal("Negotiate", Assert.Single(response.Headers.WwwAuthenticate).Scheme);

        // Without a domain, Windows falls back to NTLM: the account is right, the way to prove it is not.
        using var client = _programs.Client(address, credentials: CredentialCache.DefaultCredentials);
        Assert.Equal((HttpStatusCode.Forbidden, "kerberos-required"), await Read(await client.GetAsync(address, Cancellation)));
    }

    [Fact]
    public void Configuration_must_be_valid()
    {
        AdministrationOptions[] wrong =
        [
            Options with { Listen = "localhost:8444" },
            Options with { Clients = [] },
            Options with { Clients = [Known("reader", Role.Reader), Known("reader", Role.Operator)] },
            Options with { Clients = [Known("reader")] },
            Options with { Clients = [Known(" ", Role.Reader)] },
            Options with { Clients = [Known("reader", Role.Reader) with { Fingerprint = "sha-256:00" }] },
            Options with { Clients = [Known("reader", Role.Reader) with { Fingerprint = "sha-1:" + _identities["reader"].Thumbprint }] },
        ];
        foreach (var options in wrong)
        {
            Assert.Throws<InvalidDataException>(() => Build(options));
        }

        // Windows accounts only exist on Windows, where they must be known.
        Assert.Throws<InvalidDataException>(() => Build(Options with
        {
            Roles = new Dictionary<Role, IReadOnlyList<string>> { [Role.Reader] = ["EXAMPLE\\does-not-exist"] },
        }));
    }

    [Fact]
    public void Configuration_is_read_from_a_file()
    {
        File.WriteAllText(_programs.In("administration.json"), """
            {
              "listen": "192.0.2.1:8444",
              "certificate": { "thumbprint": "00" },
              "roles": { "reader": ["EXAMPLE\\readers"], "operator": ["EXAMPLE\\operators"] },
              "clients": [{ "name": "monitoring", "fingerprint": "sha-256:00", "roles": ["reader"] }]
            }
            """);
        var options = ConfigurationFile.Read<AdministrationOptions>(_programs.In("administration.json"));
        Assert.Equal(["EXAMPLE\\operators"], options.Roles[Role.Operator]);
        Assert.Equal([Role.Reader], options.Clients[0].Roles);
    }

    private static IEnumerable<RouteEndpoint> Endpoints(WebApplication application) =>
        ((IEndpointRouteBuilder)application).DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>();

    private static IEnumerable<string?> Names(JsonElement page) =>
        page.GetProperty("devices").EnumerateArray().Select(d => d.GetProperty("name").GetString());

    private static async Task<(HttpStatusCode Status, string? Code)> Read(HttpResponseMessage response) =>
        (response.StatusCode, (await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("code").GetString());

    /// <summary>Every operation of the API, so that a new one cannot be forgotten here. SessionTests has the
    /// sign-in, which is open to everyone.</summary>
    private IEnumerable<(HttpMethod Method, string Path)> Routes() =>
        from endpoint in Endpoints(_application)
        where !endpoint.RoutePattern.RawText!.Contains("/session", StringComparison.Ordinal)
        from method in endpoint.Metadata.GetRequiredMetadata<HttpMethodMetadata>().HttpMethods
        select (new HttpMethod(method), endpoint.RoutePattern.RawText!
            .Replace("/api/v1/", "", StringComparison.Ordinal).Replace("{name}", "sw-lab-01", StringComparison.Ordinal)
            .Replace("{profile}", "web", StringComparison.Ordinal)
            .Replace("{service}", "gateway", StringComparison.Ordinal));

    private ClientOptions Known(string name, params Role[] roles) => new()
    {
        Name = name,
        Fingerprint = _identities.TryGetValue(name, out var identity)
            ? "sha-256:" + identity.GetCertHashString(HashAlgorithmName.SHA256)
            : "sha-256:" + new string('0', 64),
        Roles = roles,
    };

    private WebApplication Build(AdministrationOptions options, TimeProvider? clock = null) => AdministrationHost.Build(
        options, _store, new EnrollmentService(_store, new Unavailable(), TimeProvider.System, new()), _monitor,
        clock ?? TimeProvider.System, NullLoggerFactory.Instance, records: _records, services: _services);

    /// <summary>Asks to link a certificate as an operator.</summary>
    /// <summary>A certificate issued without AegisEST may be badly made. The page of the device must still open.</summary>
    [Fact]
    public void Certificate_with_unreadable_names_is_still_shown()
    {
        using var key = World.NewKey();
        var request = new CertificateRequest("CN=old", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", [0x30, 0x03, 0x87, 0x01, 0x0A], false));
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now, now.AddDays(1));
        var view = CertificateView.From(new(
            "00", certificate.RawData, Guid.NewGuid(), "", "00", now, now.AddDays(1), CertificateState.Linked));
        Assert.Equal("CN=old", view.Subject);
        Assert.Empty(view.Names);
    }

    private Task<HttpResponseMessage> Link(string device, string serialNumber) =>
        Send("operator", HttpMethod.Post, $"devices/{device}/certificates", new { serialNumber });

    /// <summary>Has the authority issue a certificate that AegisEST does not know, and gives its serial number.</summary>
    private async Task<string> AddUnknown(string request, ECDsa? key = null)
    {
        using var created = World.NewKey();
        var issued = _programs.Authority.Issue(World.Request(key ?? created)).Certificate;
        using var parsed = X509CertificateLoader.LoadCertificate(issued);

        // AD CS may write the number without its first zeros.
        var serial = parsed.SerialNumber.TrimStart('0');
        var now = DateTimeOffset.UtcNow;
        await _store.ChangeAsync(
            s =>
            {
                s.Save(new UnknownCertificate(serial, UnknownCertificateKind.IssuedElsewhere, request, @"LAB\alice", now.AddDays(1), now));
                return 0;
            },
            Cancellation);
        _records.Outcome = id => id.Value == request ? new AuthorityOutcome.Issued(issued, id) : new AuthorityOutcome.Pending(id);
        return serial;
    }

    private HttpClient Client(string? name) => _programs.Client(Address, name is null ? null : _identities[name]);

    private async Task<HttpResponseMessage> Send(string? name, HttpMethod method, string path, object? content = null)
    {
        using var client = Client(name);
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Add("AegisEST-Request", "1");
        request.Content = content is null ? null : JsonContent.Create(content);
        return await client.SendAsync(request, Cancellation);
    }

    private async Task<(HttpStatusCode Status, string? Code)> Error(string? name, HttpMethod method, string path) =>
        await Read(await Send(name, method, path));

    private async Task<JsonElement> Get(string name, string path)
    {
        var response = await Send(name, HttpMethod.Get, path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
    }

    private sealed class Unavailable : IRevocationStatus
    {
        public RevocationAnswer Check(X509Certificate2 certificate) => RevocationAnswer.Unknown;
    }
}

//===============================================================================================================
// Name        : AdministrationInventoryTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the API on profiles and devices.
// Description : Creation, change, removal and import, and refusal of each kind of mistake.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.AdministrationInventoryTests
//===============================================================================================================

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using AegisEST.Audit;
using AegisEST.Inventory;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>Profiles and devices, through the API.</summary>
public sealed partial class AdministrationTests
{
    private string Authorities => File.ReadAllText(_programs.In("ca.pem"));

    [Fact]
    public async Task Profile_can_be_read_changed_and_written_back()
    {
        var profile = Assert.Single((await Get("reader", "profiles")).EnumerateArray());
        Assert.Equal(profile.GetRawText(), (await Get("reader", "profiles/web")).GetRawText());
        Assert.Equal(["web"], Strings(profile, "labels"));
        Assert.True(profile.GetProperty("default").GetBoolean());
        Assert.Equal("forbidden", profile.GetProperty("keyReuse").GetString());
        var certificates = profile.GetProperty("authorityCertificates").EnumerateArray().ToList();
        Assert.Equal(
            _programs.Authority.Chain.Select(c => Convert.ToHexString(SHA256.HashData(c))),
            certificates.Select(c => c.GetProperty("fingerprint").GetString()));

        // What an operator gives to a device: the certificate, the fingerprint that the device displays, and the root.
        Assert.Equal(
            _programs.Authority.Chain, certificates.Select(c => X509Certificate2.CreateFromPem(c.GetProperty("pem").GetString()).RawData));
        Assert.Equal(
            _programs.Authority.Chain.Select(c => X509CertificateLoader.LoadCertificate(c).Thumbprint),
            certificates.Select(c => c.GetProperty("sha1Fingerprint").GetString()));
        Assert.Equal(
            certificates.Select((_, i) => i == certificates.Count - 1),
            certificates.Select(c => c.GetProperty("isRoot").GetBoolean()));

        // Written as it was read: nothing changes.
        var written = Settings(profile);
        Assert.Equal(HttpStatusCode.OK, (await Send("administrator", HttpMethod.Put, "profiles/web", written)).StatusCode);
        Assert.Equal(5, (await _programs.Read(s => s.ListAuditEvents())).Count);

        written["maximumValidityDays"] = 90;
        written["keyReuse"] = "allowedUntilAge";
        written["labels"] = new JsonArray("switches");
        var response = await Send("administrator", HttpMethod.Put, "profiles/web", written);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var changed = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        Assert.Equal(["switches"], Strings(changed, "labels"));
        var saved = (await _programs.Read(s => s.FindProfileByLabel("switches")))!;
        Assert.Equal(
            ("web", TimeSpan.FromDays(90), KeyReuse.AllowedUntilAge), (saved.Name, saved.MaximumValidity, saved.KeyReuse));
        Assert.Equal(_programs.Authority.Chain, saved.Authorities);
        Assert.Null(await _programs.Read(s => s.FindProfileByLabel("web")));
        Assert.Equal(
            [AuditAction.ProfileSaved, AuditAction.LabelSaved, AuditAction.LabelRemoved],
            (await _programs.Read(s => s.ListAuditEvents(last: 3))).Select(e => e.Entry.Action));
    }

    [Fact]
    public async Task Operator_cannot_give_a_name_outside_the_domains_of_the_profile()
    {
        var written = Settings(await Get("reader", "profiles/web"));
        written["dnsDomains"] = new JsonArray("Example.com");
        var response = await Send("administrator", HttpMethod.Put, "profiles/web", written);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["example.com"], Strings(await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation), "dnsDomains"));
        Assert.Contains("domains example.com", (await _programs.Read(s => s.ListAuditEvents(last: 1)))[0].Entry.Detail, StringComparison.Ordinal);

        var device = JsonSerializer.SerializeToNode(NewDevice("ap-01"))!.AsObject();
        device["profiles"]![0]!["dnsNames"] = new JsonArray("dc.other.example");
        response = await Send("operator", HttpMethod.Post, "devices", device);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        var title = problem.GetProperty("title").GetString();
        Assert.Contains("ap-01", title, StringComparison.Ordinal);
        Assert.Contains("dc.other.example", title, StringComparison.Ordinal);
        Assert.Contains("example.com", title, StringComparison.Ordinal);
        Assert.Null(await _programs.Read(s => s.FindDevice("ap-01")));
        Assert.Equal(HttpStatusCode.Created, (await Send("operator", HttpMethod.Post, "devices", NewDevice("ap-01"))).StatusCode);
    }

    [Fact]
    public async Task Domains_that_exclude_an_existing_device_are_refused()
    {
        // The administrator learns it now, and not when the device can no longer renew.
        var written = Settings(await Get("reader", "profiles/web"));
        written["dnsDomains"] = new JsonArray("other.example");
        var response = await Send("administrator", HttpMethod.Put, "profiles/web", written);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        Assert.Contains("sw-lab-01", problem.GetProperty("title").GetString(), StringComparison.Ordinal);
        Assert.Empty((await _programs.Read(s => s.FindProfile("web")))!.DnsDomains);
    }

    [Fact]
    public async Task New_profile_can_become_the_default_but_never_takes_a_label()
    {
        var profile = new { authorityProfile = "Lab8021X", authorities = Authorities, labels = new[] { "dot1x" }, @default = true };
        var response = await Send("administrator", HttpMethod.Put, "profiles/dot1x", profile);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("/api/v1/profiles/dot1x", response.Headers.Location!.OriginalString);
        Assert.Equal("dot1x", (await _programs.Read(s => s.FindProfileByLabel(null)))!.Name);
        Assert.False((await Get("reader", "profiles/web")).GetProperty("default").GetBoolean());

        string[] taken = ["web"];
        response = await Send("administrator", HttpMethod.Put, "profiles/other", profile with { labels = taken });
        Assert.Equal((HttpStatusCode.Conflict, "label-in-use"), await Read(response));
        Assert.Null(await _programs.Read(s => s.FindProfile("other")));

        // Without a default profile, a device must send a label.
        Assert.Equal(HttpStatusCode.OK, (await Send("administrator", HttpMethod.Put, "profiles/dot1x", profile with { @default = false })).StatusCode);
        Assert.Null(await _programs.Read(s => s.FindProfileByLabel(null)));
    }

    [Theory]
    [InlineData("authorityProfile", "\" \"")]
    [InlineData("authorityProfile", "\"a\\nb\"")]
    [InlineData("authorities", "\"\"")]
    [InlineData("authorities", "\"-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\"")]
    [InlineData("authorities", "\"issuer\"")]
    [InlineData("authorities", "\"device\"")]
    [InlineData("labels", "[\"cacerts\"]")]
    [InlineData("labels", "[\"a/b\"]")]
    [InlineData("labels", "[null]")]
    [InlineData("extendedKeyUsages", "[]")]
    [InlineData("extendedKeyUsages", "[null]")]
    [InlineData("extendedKeyUsages", "[\"serverAuth\"]")]
    [InlineData("maximumValidityDays", "0")]
    [InlineData("maximumValidityDays", "100000")]
    [InlineData("maximumKeyAgeDays", "0")]
    [InlineData("keyReuse", "\"always\"")]
    [InlineData("dnsDomains", "[null]")]
    [InlineData("dnsDomains", "[\"\"]")]
    [InlineData("dnsDomains", "[\"*.example.com\"]")]
    [InlineData("dnsDomains", "[\".example.com\"]")]
    [InlineData("dnsDomains", "[\"example.com.\"]")]
    [InlineData("dnsDomains", "[\"example com\"]")]
    [InlineData("other", "1")]
    public async Task Profile_with_a_mistake_is_refused(string setting, string value)
    {
        var chain = _programs.Authority.Chain;
        value = value switch
        {
            "\"issuer\"" => JsonSerializer.Serialize(PemEncoding.WriteString("CERTIFICATE", chain[0])),
            "\"device\"" => JsonSerializer.Serialize(
                Authorities + "\n" + PemEncoding.WriteString("CERTIFICATE", _identities["reader"].RawData)),
            _ => value,
        };
        var profile = new JsonObject { ["authorityProfile"] = "Lab", ["authorities"] = Authorities };
        profile[setting] = JsonNode.Parse(value);
        var response = await Send("administrator", HttpMethod.Put, "profiles/new", profile);
        Assert.Equal((HttpStatusCode.BadRequest, "invalid-request"), await Read(response));
        Assert.Null(await _programs.Read(s => s.FindProfile("new")));
        Assert.Equal(5, (await _programs.Read(s => s.ListAuditEvents())).Count);
    }

    [Fact]
    public async Task New_device_enrolls_with_the_names_it_was_given()
    {
        var response = await Send("operator", HttpMethod.Post, "devices", NewDevice("ap-01"));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("/api/v1/devices/ap-01", response.Headers.Location!.OriginalString);
        Assert.Equal(
            (HttpStatusCode.Conflict, "device-exists"),
            await Read(await Send("operator", HttpMethod.Post, "devices", NewDevice("AP-01"))));

        var allowed = Assert.Single((await Get("reader", "devices/ap-01/profiles")).EnumerateArray());
        Assert.Equal("web", allowed.GetProperty("profile").GetString());
        Assert.Equal(["O=\"Example, Inc.\", CN=ap-01.example.com"], Strings(allowed, "subjects"));
        Assert.Equal(["ap-01.example.com"], Strings(allowed, "dnsNames"));
        Assert.Equal(["192.0.2.7", "2001:db8::7"], Strings(allowed, "ipAddresses"));
        Assert.True(allowed.GetProperty("renewalAllowed").GetBoolean());

        // Written as it was read: nothing changes.
        var before = (await _programs.Read(s => s.ListAuditEvents())).Count;
        var written = JsonNode.Parse(allowed.GetRawText())!.AsObject();
        written.Remove("profile");
        Assert.Equal(HttpStatusCode.OK, (await Send("operator", HttpMethod.Put, "devices/ap-01/profiles/web", written)).StatusCode);
        Assert.Equal(before, (await _programs.Read(s => s.ListAuditEvents())).Count);

        written["renewalAllowed"] = false;
        Assert.Equal(HttpStatusCode.OK, (await Send("operator", HttpMethod.Put, "devices/ap-01/profiles/web", written)).StatusCode);
        var last = Assert.Single(await _programs.Read(s => s.ListAuditEvents(last: 1))).Entry;
        Assert.Equal(
            (AuditAction.AuthorizationSaved, "ap-01", "web", "certificate:operator", "127.0.0.1"),
            (last.Action, last.Device, last.Profile, last.Author.Name, last.Source));
    }

    [Fact]
    public async Task Profile_removed_from_a_device_can_no_longer_be_used()
    {
        await Send("operator", HttpMethod.Post, "devices/sw-lab-01/enrollments", new { profile = "web" });
        var response = await Send("operator", HttpMethod.Delete, "devices/sw-lab-01/profiles/web");
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(
            AuditAction.AuthorizationRemoved, Assert.Single(await _programs.Read(s => s.ListAuditEvents(last: 1))).Entry.Action);
        var device = await Get("reader", "devices/sw-lab-01");
        Assert.Empty(Strings(device, "profiles"));
        Assert.Empty(device.GetProperty("openEnrollments").EnumerateArray());
        Assert.Equal(
            (HttpStatusCode.Conflict, "enrollment-not-possible"),
            await Read(await Send("operator", HttpMethod.Post, "devices/sw-lab-01/enrollments", new { profile = "web" })));
        Assert.Equal(
            (HttpStatusCode.NotFound, "unknown-authorization"),
            await Error("operator", HttpMethod.Delete, "devices/sw-lab-01/profiles/web"));
    }

    [Fact]
    public async Task Devices_are_imported_together_or_not_at_all()
    {
        var devices = Enumerable.Range(1, 1000).Select(i => NewDevice($"ap-{i:D4}")).ToList();
        var wrong = devices.Append(NewDevice("ap 1:2"));
        Assert.Equal(
            (HttpStatusCode.BadRequest, "invalid-request"),
            await Read(await Send("operator", HttpMethod.Post, "devices/import", new { devices = devices[..5].Concat(wrong.TakeLast(1)) })));
        Assert.Equal(1, (await Get("reader", "devices")).GetProperty("total").GetInt32());
        Assert.Equal(
            (HttpStatusCode.BadRequest, "invalid-request"),
            await Read(await Send("operator", HttpMethod.Post, "devices/import", new { devices = wrong })));

        // An existing device keeps its state.
        await Send("operator", HttpMethod.Post, "devices/sw-lab-01/ban", new { reason = "stolen" });
        devices[0] = NewDevice("sw-lab-01");
        Assert.Equal((999, 1, 0), await Import(devices));
        Assert.Equal((0, 0, 1000), await Import(devices));
        Assert.Equal("banned", (await Get("reader", "devices/sw-lab-01")).GetProperty("state").GetString());
        Assert.True(AuditChain.Check(await _programs.Read(s => s.ListAuditEvents())).IsIntact);

        async Task<(int, int, int)> Import(object list)
        {
            var response = await Send("operator", HttpMethod.Post, "devices/import", new { devices = list });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
            return (
                result.GetProperty("added").GetInt32(), result.GetProperty("changed").GetInt32(),
                result.GetProperty("unchanged").GetInt32());
        }
    }

    [Theory]
    [InlineData("name", "\"\"")]
    [InlineData("name", "\" ap-01\"")]
    [InlineData("name", "\"ap:01\"")]
    [InlineData("name", "\"ap/01\"")]
    [InlineData("name", "\"..\"")]
    [InlineData("name", "\"ap\\u000001\"")]
    [InlineData("profile", "\"other\"")]
    [InlineData("subjects", "[]")]
    [InlineData("subjects", "[\"ap-01\"]")]
    [InlineData("subjects", "[\"\"]")]
    [InlineData("dnsNames", "[\"\"]")]
    [InlineData("dnsNames", "[\"*.example.com\"]")]
    [InlineData("ipAddresses", "[\"192.0.2.300\"]")]
    [InlineData("ipAddresses", "[\"1\"]")]
    [InlineData("subjects", "[null]")]
    [InlineData("dnsNames", "[null]")]
    [InlineData("ipAddresses", "[null]")]
    public async Task Device_with_a_mistake_is_refused(string setting, string value)
    {
        var device = JsonSerializer.SerializeToNode(NewDevice("ap-01"))!.AsObject();
        (setting == "name" ? device : device["profiles"]![0]!.AsObject())[setting] = JsonNode.Parse(value);
        Assert.Equal((HttpStatusCode.BadRequest, "invalid-request"), await Read(await Send("operator", HttpMethod.Post, "devices", device)));
        Assert.Equal(5, (await _programs.Read(s => s.ListAuditEvents())).Count);
    }

    [Theory]
    [InlineData("devices", "{\"name\":\"ap-01\",\"profiles\":[null]}")]
    [InlineData("devices/import", "{\"devices\":[null]}")]
    public async Task Empty_entry_is_refused(string path, string body) => Assert.Equal(
        (HttpStatusCode.BadRequest, "invalid-request"),
        await Read(await Send("operator", HttpMethod.Post, path, JsonNode.Parse(body)!)));

    [Fact]
    public async Task Missing_profile_or_device_has_its_own_code()
    {
        var allowed = new { subjects = new[] { "CN=x" } };
        Assert.Equal((HttpStatusCode.NotFound, "unknown-profile"), await Error("reader", HttpMethod.Get, "profiles/other"));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-device"), await Error("reader", HttpMethod.Get, "devices/other/profiles"));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-device"), await Error("operator", HttpMethod.Delete, "devices/other/profiles/web"));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-device"), await Read(await Send("operator", HttpMethod.Put, "devices/other/profiles/web", allowed)));
        Assert.Equal((HttpStatusCode.NotFound, "unknown-profile"), await Read(await Send("operator", HttpMethod.Put, "devices/sw-lab-01/profiles/other", allowed)));
    }

    private static object NewDevice(string name) => new
    {
        name,
        profiles = new[]
        {
            new
            {
                profile = "web",
                subjects = new[] { $"O=\"Example, Inc.\", CN={name}.example.com" },
                dnsNames = new[] { $"{name}.example.com" },
                ipAddresses = new[] { "192.0.2.7", "2001:db8::7" },
            },
        },
    };

    private static JsonObject Settings(JsonElement profile)
    {
        var settings = JsonNode.Parse(profile.GetRawText())!.AsObject();
        settings.Remove("name");
        settings.Remove("authorityCertificates");
        return settings;
    }

    private static IEnumerable<string?> Strings(JsonElement value, string name) =>
        value.GetProperty(name).EnumerateArray().Select(s => s.GetString());
}

//===============================================================================================================
// Name        : SettingsTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks the settings that are changed from the web interface.
// Description : The control program runs with its API, a server of CRLs and a syslog server. Each new value must be
//               tried before it is saved, then used after a restart, in place of the one of the configuration file.
// Usage       : dotnet test --project tests/Integration
//===============================================================================================================

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.Service;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AegisEST.Tests.Integration;

/// <summary>The settings, from the API to the next start of the control program.</summary>
public sealed class SettingsTests : IAsyncLifetime
{
    private readonly Programs _programs = new();
    private readonly Dictionary<Role, X509Certificate2> _identities = [];
    private SyslogServer _syslog = null!;
    private X509Certificate2 _syslogCertificate = null!;
    private WebApplication _pki = null!;
    private WebApplication? _control;
    private ControlOptions _file = null!;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Address of a CRL that the authority of the profile signed.</summary>
    private string Crl => _pki.Urls.Single() + "/ca.crl";

    private string Server => $"localhost:{_syslog.Port}";

    private string Authority => File.ReadAllText(_programs.In("ca.pem"));

    public async ValueTask InitializeAsync()
    {
        await _programs.Import(Programs.Inventory);
        foreach (var role in Enum.GetValues<Role>())
        {
            _identities[role] = Issue(role.ToString());
        }

        _syslogCertificate = Issue("localhost");
        _syslog = new(_syslogCertificate);
        using var stranger = new LabAuthority(TimeProvider.System);
        var (complete, delta, unknown) = (_programs.Authority.Crl(1), _programs.Authority.DeltaCrl(2, 1, []), stranger.Crl(1));
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _pki = builder.Build();
        _pki.MapGet("/ca.crl", () => Results.Bytes(complete));
        _pki.MapGet("/ca+.crl", () => Results.Bytes(delta));
        _pki.MapGet("/stranger.crl", () => Results.Bytes(unknown));
        await _pki.StartAsync(Cancellation);
        _file = new()
        {
            Database = _programs.Database,
            Channel = _programs.Channel,
            Crls = [_programs.In("lab.crl")],
            Logs = new() { Folder = Directory.CreateDirectory(_programs.In("logs")).FullName },
            Administration = new()
            {
                Listen = "127.0.0.1:0",
                Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
                Clients = [.. _identities.Select(i => new ClientOptions
                {
                    Name = i.Key.ToString(),
                    Fingerprint = "sha-256:" + i.Value.GetCertHashString(HashAlgorithmName.SHA256),
                    Roles = [i.Key],
                })],
            },
        };
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        await _pki.DisposeAsync();
        await _syslog.DisposeAsync();
        await _programs.DisposeAsync();
        _syslogCertificate.Dispose();
        foreach (var identity in _identities.Values)
        {
            identity.Dispose();
        }
    }

    [Fact]
    public async Task Everyone_reads_the_settings_of_the_file()
    {
        _file = _file with { AuditRetentionDays = 365, Syslog = new() { Server = Server, AuthorityFile = _programs.In("ca.pem") } };
        await RestartAsync();
        var settings = await Get();
        Assert.Equal([_programs.In("lab.crl")], Strings(Value(settings, "crls").GetProperty("complete")));
        Assert.Empty(Strings(Value(settings, "crls").GetProperty("delta")));
        Assert.Equal(Server, Value(settings, "syslog").GetProperty("server").GetString());
        Assert.Contains("BEGIN CERTIFICATE", Value(settings, "syslog").GetProperty("authorities").GetString(), StringComparison.Ordinal);
        Assert.Equal(365, Value(settings, "retention").GetProperty("days").GetInt32());
        foreach (var name in new[] { "crls", "syslog", "retention" })
        {
            Assert.False(settings.GetProperty(name).GetProperty("fromWeb").GetBoolean());
            Assert.False(settings.GetProperty(name).GetProperty("pending").GetBoolean());
        }

        // What only the file can change.
        var fixedOnes = settings.GetProperty("file");
        Assert.Equal(_programs.Database, fixedOnes.GetProperty("database").GetString());
        Assert.Equal(_programs.In("logs"), fixedOnes.GetProperty("logs").GetString());
        Assert.Equal("127.0.0.1:0", fixedOnes.GetProperty("listen").GetString());
        Assert.Equal(JsonValueKind.Null, fixedOnes.GetProperty("authority").ValueKind);
        var access = fixedOnes.GetProperty("access").EnumerateArray().ToList();
        Assert.Equal(["reader", "operator", "administrator"], access.Select(a => a.GetProperty("role").GetString()));
        Assert.Equal(["Operator"], Strings(access[1].GetProperty("members")));
    }

    [Fact]
    public async Task Saved_crls_are_used_after_the_next_start()
    {
        await RestartAsync();
        var delta = _pki.Urls.Single() + "/ca+.crl";
        Assert.Equal(HttpStatusCode.NoContent, (await Put("crls", new { complete = new[] { $" {Crl} " }, delta = new[] { delta } })).StatusCode);
        var saved = (await Get()).GetProperty("crls");
        Assert.Equal([Crl], Strings(saved.GetProperty("value").GetProperty("complete")));
        Assert.True(saved.GetProperty("fromWeb").GetBoolean());
        Assert.True(saved.GetProperty("pending").GetBoolean());
        var entry = await LastEvent();
        Assert.Equal(
            (AuditAction.SettingsChanged, AuditResult.Success, "certificate:Administrator", $"CRL: {Crl}; delta CRL: {delta}"),
            (entry.Action, entry.Result, entry.Author.Name, entry.Detail));

        // Until then, the program works as before.
        Assert.Equal(_file.Crls, _control!.Services.GetRequiredService<ControlOptions>().Crls);
        await RestartAsync();
        var used = _control!.Services.GetRequiredService<ControlOptions>();
        Assert.Equal([Crl], used.Crls);
        Assert.Equal([delta], used.DeltaCrls);
        Assert.False((await Get()).GetProperty("crls").GetProperty("pending").GetBoolean());
        Assert.Contains("crls", await Log(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("invalid-request", "")]
    [InlineData("invalid-request", "ldap:///CN=ca")]
    [InlineData("invalid-request", "/etc/hostname")]
    [InlineData("invalid-request", "file:///etc/hostname")]
    [InlineData("invalid-request", "http://user:password@pki.example.com/ca.crl")]
    [InlineData("invalid-request", "{pki}/ca.crl", "{pki}/ca.crl")]
    [InlineData("setting-not-working", "{pki}/missing.crl")]
    [InlineData("setting-not-working", "{pki}/stranger.crl")]
    [InlineData("setting-not-working", "{pki}/ca+.crl")]
    [InlineData("setting-not-working", "{pki}/ca.crl", "{pki}/stranger.crl")]
    public async Task Crl_that_cannot_be_used_is_not_saved(string code, string complete, string? delta = null)
    {
        await RestartAsync();
        var root = _pki.Urls.Single();
        await RefusedAsync(code, "crls", new
        {
            complete = complete.Length == 0 ? [] : new[] { complete.Replace("{pki}", root, StringComparison.Ordinal) },
            delta = delta is null ? [] : new[] { delta.Replace("{pki}", root, StringComparison.Ordinal) },
        });
    }

    [Fact]
    public async Task File_that_is_already_used_can_stay_in_the_list()
    {
        await File.WriteAllBytesAsync(_programs.In("lab.crl"), _programs.Authority.Crl(1), Cancellation);
        await RestartAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await Put("crls", new { complete = new[] { _programs.In("lab.crl"), Crl }, delta = Array.Empty<string>() })).StatusCode);
    }

    [Fact]
    public async Task Saved_syslog_server_receives_the_log_after_the_next_start()
    {
        // The file only gives the certificate of AegisEST, which is kept.
        _syslog.CertificateRequired = true;
        _file = _file with
        {
            Syslog = new()
            {
                Server = "old.example.invalid",
                Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
            },
        };
        await RestartAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await Put("syslog", new { server = Server, authorities = Authority, fingerprint = (string?)null })).StatusCode);
        Assert.StartsWith($"syslog: {Server}, recognized by CN=Lab ", (await LastEvent()).Detail, StringComparison.Ordinal);
        Assert.Empty(_syslog.Received);
        await RestartAsync();
        for (var i = 0; i < 100 && _syslog.Received.IsEmpty; i++)
        {
            await Task.Delay(100, Cancellation);
        }

        Assert.Equal(1, _syslog.Numbers.First());
        Assert.False((await Get()).GetProperty("syslog").GetProperty("pending").GetBoolean());

        // Without a server any more, although the file has one.
        Assert.Equal(HttpStatusCode.NoContent, (await Put("syslog", new { server = (string?)null, authorities = (string?)null, fingerprint = (string?)null })).StatusCode);
        Assert.Equal("syslog: none", (await LastEvent()).Detail);
        await RestartAsync();
        Assert.Null(_control!.Services.GetService<SyslogSender>());
        Assert.Equal(JsonValueKind.Null, Value(await Get(), "syslog").GetProperty("server").ValueKind);
    }

    [Fact]
    public async Task Syslog_server_is_recognized_before_it_is_saved()
    {
        await RestartAsync();
        var expected = "sha-256:" + _syslogCertificate.GetCertHashString(HashAlgorithmName.SHA256);
        Assert.Equal(HttpStatusCode.NoContent, (await Put("syslog", new { server = Server, authorities = (string?)null, fingerprint = expected })).StatusCode);
        using var other = new LabAuthority(TimeProvider.System);
        var stranger = PemEncoding.WriteString("CERTIFICATE", other.Chain[^1]);
        foreach (var (code, server, authorities, fingerprint) in new (string, string?, string?, string?)[]
        {
            // The system does not know the authority of this server.
            ("setting-not-working", Server, null, null),
            ("setting-not-working", Server, stranger, null),
            ("setting-not-working", Server, null, "sha-256:" + new string('0', 64)),
            ("setting-not-working", "localhost:1", Authority, null),
            ("invalid-request", Server, null, "sha-256:00"),
            ("invalid-request", Server, "not a certificate", null),
            ("invalid-request", Server, Authority, expected),
            ("invalid-request", "localhost/path", Authority, null),
            ("invalid-request", null, Authority, null),

            // Never read as "accept what the system accepts".
            ("invalid-request", Server, "", null),
            ("invalid-request", Server, null, " "),
        })
        {
            var response = await Put("syslog", new { server, authorities, fingerprint });
            Assert.Equal((code, server), ((await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("code").GetString(), server));
        }

        Assert.Equal(expected, Value(await Get(), "syslog").GetProperty("fingerprint").GetString());
    }

    [Fact]
    public async Task Retention_is_changed_within_its_limits()
    {
        _file = _file with { AuditRetentionDays = 365 };
        await RestartAsync();
        foreach (var days in new[] { -1, 0, 29, 36501 })
        {
            await RefusedAsync("invalid-request", "retention", new { days });
        }

        Assert.Equal(HttpStatusCode.NoContent, (await Put("retention", new { days = 30 })).StatusCode);
        Assert.Equal("audit log kept for 30 days", (await LastEvent()).Detail);
        await RestartAsync();
        Assert.Equal(30, _control!.Services.GetRequiredService<ControlOptions>().AuditRetentionDays);

        // "For ever" also replaces the number of the file.
        Assert.Equal(HttpStatusCode.NoContent, (await Put("retention", new { days = (int?)null })).StatusCode);
        Assert.Equal("audit log kept for ever", (await LastEvent()).Detail);
        await RestartAsync();
        Assert.Null(_control!.Services.GetRequiredService<ControlOptions>().AuditRetentionDays);
    }

    [Fact]
    public async Task Change_that_goes_back_to_the_value_in_use_needs_no_restart()
    {
        _file = _file with { AuditRetentionDays = 365 };
        await RestartAsync();
        await Put("retention", new { days = 30 });
        Assert.True((await Get()).GetProperty("retention").GetProperty("pending").GetBoolean());
        await Put("retention", new { days = 365 });
        Assert.False((await Get()).GetProperty("retention").GetProperty("pending").GetBoolean());
    }

    [Theory]
    [InlineData("crls", "{}")]
    [InlineData("crls", """{"complete":["ldap:///CN=ca"],"delta":[]}""")]
    [InlineData("syslog", """{"server":"localhost/path","authorities":null,"fingerprint":null}""")]
    [InlineData("syslog", """{"server":"localhost","authorities":"damaged","fingerprint":null}""")]
    [InlineData("retention", """{"days":1}""")]
    [InlineData("retention", "damaged")]
    public async Task Damaged_setting_does_not_prevent_the_start(string name, string value)
    {
        // Otherwise, nobody could correct it from the web interface.
        await _programs.Read(s =>
        {
            s.SaveSetting(name, value);
            return 0;
        });
        _file = _file with { AuditRetentionDays = 365, Syslog = new() { Server = Server, AuthorityFile = _programs.In("ca.pem") } };
        await RestartAsync();
        var used = _control!.Services.GetRequiredService<ControlOptions>();
        Assert.Equal((_file.Crls, _file.AuditRetentionDays, _file.Syslog), (used.Crls, used.AuditRetentionDays, used.Syslog));
        var settings = await Get();
        Assert.False(settings.GetProperty(name).GetProperty("fromWeb").GetBoolean());
        Assert.False(settings.GetProperty(name).GetProperty("pending").GetBoolean());
        Assert.Contains("cannot be used", await Log(), StringComparison.Ordinal);
    }

    /// <summary>Sends a value that must be refused, and checks that nothing changes.</summary>
    private async Task RefusedAsync(string code, string name, object content)
    {
        var before = (await Get()).GetRawText();
        var response = await Put(name, content);
        Assert.Equal(code, (await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("code").GetString());
        Assert.Equal(before, (await Get()).GetRawText());
        Assert.NotEqual(AuditAction.SettingsChanged, (await LastEvent()).Action);
    }

    private async Task<AuditEntry> LastEvent() => (await _programs.Read(s => s.ListAuditEvents(last: 1))).Single().Entry;

    /// <summary>Reads what the program wrote in its log file.</summary>
    private async Task<string> Log()
    {
        await StopAsync();
        return string.Concat(Directory.GetFiles(_programs.In("logs")).Select(File.ReadAllText));
    }

    private async Task StopAsync()
    {
        if (_control is not null)
        {
            await _control.DisposeAsync();
            _control = null;
        }
    }

    /// <summary>Starts the control program again, as the page of the services does.</summary>
    private async Task RestartAsync()
    {
        await StopAsync();
        _control = ControlHost.Build(_file);
        await _control.StartAsync(Cancellation);
    }

    private async Task<JsonElement> Get()
    {
        using var client = Client(Role.Reader);
        return await client.GetFromJsonAsync<JsonElement>("settings", Cancellation);
    }

    private async Task<HttpResponseMessage> Put(string name, object content)
    {
        using var client = Client(Role.Administrator);
        using var request = new HttpRequestMessage(HttpMethod.Put, "settings/" + name) { Content = JsonContent.Create(content) };
        request.Headers.Add("AegisEST-Request", "1");
        return await client.SendAsync(request, Cancellation);
    }

    private HttpClient Client(Role role) => _programs.Client(
        new(_control!.Services.GetRequiredService<AdministrationRun>().Address, "/api/v1/"), _identities[role]);

    private static JsonElement Value(JsonElement settings, string name) => settings.GetProperty(name).GetProperty("value");

    private static IEnumerable<string?> Strings(JsonElement list) => list.EnumerateArray().Select(i => i.GetString());

    /// <summary>Creates a certificate with its key.</summary>
    private X509Certificate2 Issue(string name)
    {
        using var key = World.NewKey();
        using var issued = X509CertificateLoader.LoadCertificate(
            _programs.Authority.Issue(World.Request(key, $"CN={name}", name)).Certificate);
        using var joined = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
    }
}

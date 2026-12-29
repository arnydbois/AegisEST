//===============================================================================================================
// Name        : SessionTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the sign-in with a name and a password.
// Description : Sessions, their end, repeated attempts and what a browser is asked. The domain is simulated, except
//               in a test for Windows.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.SessionTests
//===============================================================================================================

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AegisEST.API;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Logging.Abstractions;

namespace AegisEST.Tests.Integration;

/// <summary>The sessions of the web interface, over HTTPS, with a simulated domain.</summary>
public sealed class SessionTests : IAsyncLifetime
{
    private readonly Programs _programs = new();
    private readonly Clock _clock = new() { Now = DateTimeOffset.UtcNow };
    private readonly Domain _domain = new();
    private SqliteStore _store = null!;
    private WebApplication _application = null!;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private Uri Address => new(new Uri(_application.Urls.Single()), "/api/v1/");

    public async ValueTask InitializeAsync()
    {
        await _programs.Import(Programs.Inventory);
        _store = SqliteStore.Open(_programs.Database, TimeProvider.System);
        _application = Build(_domain);
        await _application.StartAsync(Cancellation);
    }

    public async ValueTask DisposeAsync()
    {
        await _application.DisposeAsync();
        _store.Dispose();
        await _programs.DisposeAsync();
    }

    [Fact]
    public async Task Password_opens_a_session_with_the_roles_of_the_account()
    {
        using var client = _programs.Client(Address);
        var before = await client.GetFromJsonAsync<JsonElement>("session", Cancellation);
        Assert.Equal(JsonValueKind.Null, before.GetProperty("caller").ValueKind);
        Assert.True(before.GetProperty("windowsAccounts").GetBoolean());

        var response = await SignIn(client);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var caller = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        Assert.Equal(@"LAB\alice", caller.GetProperty("name").GetString());
        Assert.Equal(["operator"], caller.GetProperty("roles").EnumerateArray().Select(r => r.GetString()));
        Assert.True(caller.GetProperty("session").GetBoolean());

        // Only this browser, over HTTPS and on this site, can use the cookie. No script can read it.
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.StartsWith("__Host-", cookie, StringComparison.Ordinal);
        foreach (var protection in new[] { "path=/", "secure", "httponly", "samesite=strict" })
        {
            Assert.Contains(protection, cookie, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain(Domain.Password, cookie, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("me", Cancellation)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Post(client, "devices/sw-lab-01/disable")).StatusCode);
        Assert.Equal((HttpStatusCode.Forbidden, "not-allowed"), await Read(await Post(client, "issuance/resume")));
        var events = await _programs.Read(s => s.ListAuditEvents());
        Assert.Contains(events, e => e.Entry.Author.Name == @"LAB\alice");
    }

    [Fact]
    public async Task Session_ends_when_its_user_leaves()
    {
        using var client = _programs.Client(Address);
        var cookie = Cookie(await SignIn(client));
        Assert.Equal(HttpStatusCode.NoContent, (await Send(client, HttpMethod.Delete, "session")).StatusCode);

        // The browser forgets the cookie, and a copy of it is worth nothing.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("me", Cancellation)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await With(cookie));
    }

    [Fact]
    public async Task Session_ends_after_30_minutes_without_use()
    {
        using var client = _programs.Client(Address);
        await SignIn(client);
        for (var i = 0; i < 3; i++)
        {
            _clock.Now += TimeSpan.FromMinutes(29);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("me", Cancellation)).StatusCode);
        }

        _clock.Now += TimeSpan.FromMinutes(31);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("me", Cancellation)).StatusCode);
    }

    [Fact]
    public async Task Session_ends_after_8_hours_even_if_it_is_used()
    {
        using var client = _programs.Client(Address);
        await SignIn(client);
        for (var i = 0; i < 23; i++)
        {
            _clock.Now += TimeSpan.FromMinutes(20);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("me", Cancellation)).StatusCode);
        }

        _clock.Now += TimeSpan.FromMinutes(21);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("me", Cancellation)).StatusCode);
    }

    [Fact]
    public async Task New_sign_in_ends_the_previous_session()
    {
        using var client = _programs.Client(Address);
        var first = Cookie(await SignIn(client));
        var second = Cookie(await SignIn(client));
        Assert.NotEqual(first, second);
        Assert.Equal(HttpStatusCode.Unauthorized, await With(first));
        Assert.Equal(HttpStatusCode.OK, await With(second));
    }

    [Theory]
    [InlineData("alice", "wrong", HttpStatusCode.Unauthorized, "sign-in-refused")]
    [InlineData("nobody", Domain.Password, HttpStatusCode.Unauthorized, "sign-in-refused")]
    [InlineData("guest", Domain.Password, HttpStatusCode.Forbidden, "not-allowed")]
    [InlineData("offline", Domain.Password, HttpStatusCode.ServiceUnavailable, "domain-unavailable")]
    [InlineData("", Domain.Password, HttpStatusCode.BadRequest, "invalid-request")]
    [InlineData("alice", "", HttpStatusCode.BadRequest, "invalid-request")]
    [InlineData("alice\nsecond line", Domain.Password, HttpStatusCode.BadRequest, "invalid-request")]
    public async Task Refused_sign_in_opens_no_session(string name, string password, HttpStatusCode status, string code)
    {
        using var client = _programs.Client(Address);
        var response = await SignIn(client, name, password);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Equal((status, code), await Read(response));
    }

    [Fact]
    public async Task Repeated_failures_make_an_account_wait()
    {
        // Fewer than what usually locks the account in the domain, however the name is written.
        using var client = _programs.Client(Address);
        foreach (var name in new[] { "alice", @"LAB\alice", "ALICE@lab.example.com", "alice" })
        {
            Assert.Equal("sign-in-refused", (await Read(await SignIn(client, name, "wrong"))).Code);
        }

        Assert.Equal((HttpStatusCode.TooManyRequests, "too-many-attempts"), await Read(await SignIn(client)));
        Assert.Equal(4, _domain.Calls);
        _clock.Now += TimeSpan.FromMinutes(16);
        Assert.Equal(HttpStatusCode.OK, (await SignIn(client)).StatusCode);
    }

    [Fact]
    public async Task Accents_and_wide_letters_do_not_give_more_attempts()
    {
        // The domain ignores these differences: all these names designate the account of Alice.
        using var client = _programs.Client(Address);
        foreach (var name in new[] { "alice", "\u00e1lice", "a\u0301lice", "\uff41lice" })
        {
            Assert.Equal("sign-in-refused", (await Read(await SignIn(client, name, "wrong"))).Code);
        }

        Assert.Equal((HttpStatusCode.TooManyRequests, "too-many-attempts"), await Read(await SignIn(client, "alic\u00e9", "wrong")));
        Assert.Equal(4, _domain.Calls);
    }

    [Fact]
    public async Task Name_that_is_not_valid_text_is_refused()
    {
        // Half of a character, which cannot be compared with a name.
        using var client = _programs.Client(Address);
        using var request = new HttpRequestMessage(HttpMethod.Post, "session")
        {
            Content = new StringContent("""{"name":"\ud800","password":"wrong"}""", null, "application/json"),
        };
        request.Headers.Add("AegisEST-Request", "web");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(request, Cancellation)).StatusCode);
        Assert.Equal(0, _domain.Calls);
    }

    [Fact]
    public async Task Success_forgets_the_failures_of_the_account()
    {
        using var client = _programs.Client(Address);
        for (var i = 0; i < 10; i++)
        {
            await SignIn(client, password: "wrong");
            Assert.Equal(HttpStatusCode.OK, (await SignIn(client)).StatusCode);
        }
    }

    [Fact]
    public async Task One_computer_cannot_try_many_accounts()
    {
        using var client = _programs.Client(Address);
        for (var i = 0; i < 20; i++)
        {
            Assert.Equal("sign-in-refused", (await Read(await SignIn(client, $"user{i}", "wrong"))).Code);
        }

        Assert.Equal("too-many-attempts", (await Read(await SignIn(client, "user20", "wrong"))).Code);
    }

    [Fact]
    public async Task One_address_cannot_take_all_the_connections() =>
        await SilentConnections.Check(Address, 50, async source =>
        {
            using var client = _programs.Client(Address, source: source);
            return (await client.GetAsync("session", Cancellation)).IsSuccessStatusCode;
        });

    [Fact]
    public async Task Another_site_cannot_sign_in_or_out()
    {
        using var client = _programs.Client(Address);
        Assert.Equal("header-missing", (await Read(await client.PostAsJsonAsync("session", new { name = "alice", password = Domain.Password }, Cancellation))).Code);
        Assert.Equal("header-missing", (await Read(await client.DeleteAsync("session", Cancellation))).Code);
    }

    [Fact]
    public async Task Without_windows_accounts_no_password_is_read()
    {
        await using var application = Build(null);
        await application.StartAsync(Cancellation);
        using var client = _programs.Client(new(new Uri(application.Urls.Single()), "/api/v1/"));
        Assert.False((await client.GetFromJsonAsync<JsonElement>("session", Cancellation)).GetProperty("windowsAccounts").GetBoolean());
        Assert.Equal((HttpStatusCode.Conflict, "windows-not-used"), await Read(await SignIn(client)));
        Assert.Equal((HttpStatusCode.Conflict, "windows-not-used"), await Read(await Post(client, "session/windows")));
    }

    [Fact]
    public async Task Web_interface_never_makes_the_browser_ask_for_a_password()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows accounts only exist on Windows.");
        await using var application = Build(null, $"{Environment.UserDomainName}\\{Environment.UserName}");
        await application.StartAsync(Cancellation);
        using var client = _programs.Client(new(new Uri(application.Urls.Single()), "/api/v1/"));
        using var request = new HttpRequestMessage(HttpMethod.Get, "me");
        request.Headers.Add("AegisEST-Request", "web");
        var response = await client.SendAsync(request, Cancellation);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);

        // Only the button for the Windows session does.
        response = await Post(client, "session/windows");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Negotiate", Assert.Single(response.Headers.WwwAuthenticate).Scheme);

        // This computer has no domain: the real check answers without opening a session.
        response = await SignIn(client, "nobody-here", "wrong");
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.True((await Read(response)).Code is "sign-in-refused" or "domain-unavailable");
    }

    private static Task<HttpResponseMessage> SignIn(HttpClient client, string name = "alice", string password = Domain.Password) =>
        Send(client, HttpMethod.Post, "session", new { name, password });

    private static Task<HttpResponseMessage> Post(HttpClient client, string path) => Send(client, HttpMethod.Post, path);

    private static async Task<HttpResponseMessage> Send(HttpClient client, HttpMethod method, string path, object? content = null)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Add("AegisEST-Request", "web");
        request.Content = content is null ? null : JsonContent.Create(content);
        return await client.SendAsync(request, Cancellation);
    }

    private static async Task<(HttpStatusCode Status, string? Code)> Read(HttpResponseMessage response) =>
        (response.StatusCode, (await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation)).GetProperty("code").GetString());

    private static string Cookie(HttpResponseMessage response) =>
        Assert.Single(response.Headers.GetValues("Set-Cookie")).Split(';')[0];

    /// <summary>Uses a copy of a cookie, from another computer.</summary>
    private async Task<HttpStatusCode> With(string cookie)
    {
        using var client = _programs.Client(Address);
        using var request = new HttpRequestMessage(HttpMethod.Get, "me");
        request.Headers.Add("Cookie", cookie);
        return (await client.SendAsync(request, Cancellation)).StatusCode;
    }

    private WebApplication Build(IDomainAccounts? accounts, string? reader = null) => AdministrationHost.Build(
        new()
        {
            Listen = "127.0.0.1:0",
            Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
            Clients = [new() { Name = "monitoring", Fingerprint = "sha-256:" + new string('0', 64), Roles = [Role.Reader] }],
            Roles = reader is null ? new Dictionary<Role, IReadOnlyList<string>>()
                : new Dictionary<Role, IReadOnlyList<string>> { [Role.Reader] = [reader] },
        },
        _store, new EnrollmentService(_store, new Unavailable(), TimeProvider.System, new()),
        new AuthorityMonitor([], canRevoke: false, canReadRecords: false), _clock, NullLoggerFactory.Instance,
        accounts: accounts);

    /// <summary>A domain with an operator, an account without a role, and one whose check fails.</summary>
    private sealed class Domain : IDomainAccounts
    {
        public const string Password = "a password of the lab";

        public int Calls { get; private set; }

        public DomainAnswer Check(string name, string password, string server)
        {
            Calls++;
            return (name, password) switch
            {
                ("offline", _) => new DomainAnswer.Unavailable("no answer"),
                ("alice", Password) => new DomainAnswer.Accepted(@"LAB\alice", [Role.Operator]),
                ("guest", Password) => new DomainAnswer.Accepted(@"LAB\guest", []),
                _ => new DomainAnswer.Refused(),
            };
        }
    }

    private sealed class Unavailable : IRevocationStatus
    {
        public RevocationAnswer Check(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate) => RevocationAnswer.Unknown;
    }
}

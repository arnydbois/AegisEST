//===============================================================================================================
// Name        : Site.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Interface and browser for the tests.
// Description : Starts the real server with one certificate for each role, and opens pages in Chrome or in the
//               program named by AEGISEST_BROWSER.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.API;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Playwright;

[assembly: AssemblyFixture(typeof(AegisEST.Tests.Web.Chrome))]

namespace AegisEST.Tests.Web;

/// <summary>
/// A real browser: Chrome, as installed on this computer, or the program given by <c>AEGISEST_BROWSER</c>.
/// </summary>
public sealed class Chrome : IAsyncLifetime
{
    /// <summary>Longest time to wait for the browser, in milliseconds.</summary>
    public const float Timeout = 30_000;

    private IPlaywright _playwright = null!;

    public IBrowser Browser { get; private set; } = null!;

    public async ValueTask InitializeAsync()
    {
        // Starting the interface takes several seconds on a busy computer.
        Assertions.SetDefaultExpectTimeout(Timeout);
        var program = Environment.GetEnvironmentVariable("AEGISEST_BROWSER");
        _playwright = await Playwright.CreateAsync();
        Browser = await _playwright.Chromium.LaunchAsync(new()
        {
            ExecutablePath = program,
            Channel = program is null ? "chrome" : null,
        });
    }

    public async ValueTask DisposeAsync()
    {
        await Browser.DisposeAsync();
        _playwright.Dispose();
    }
}

/// <summary>The interface and the API on a real database, with two devices.</summary>
internal sealed class Site : IAsyncDisposable
{
    public const string CrlAddress = "http://pki.example.com/lab.crl";
    public const string DeltaCrlAddress = "http://pki.example.com/lab+.crl";

    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-");
    private readonly Dictionary<string, (byte[] Certificate, byte[] Key)> _identities = [];
    private readonly List<IBrowserContext> _contexts = [];
    private WebApplication _application = null!;

    private Site()
    {
    }

    public World World { get; } = new();

    /// <summary>What the program knows of the authority, chosen by the test.</summary>
    public required AuthorityMonitor Monitor { get; init; }

    /// <summary>Records of the authority, chosen by the test.</summary>
    public AuthorityRecords Records { get; } = new();

    /// <summary>Services of the server, chosen by the test.</summary>
    public LabServices Services { get; } = new();

    /// <summary>Settings of the control program, chosen by the test.</summary>
    public LabSettings Settings { get; } = new();

    /// <summary>Simulated domain. Without it, only the certificates are accepted.</summary>
    public required LabDomain? Domain { get; init; }

    /// <summary>Errors that the browser has shown, such as something that the security policy refused.</summary>
    public List<string> Errors { get; } = [];

    public Uri Address => new UriBuilder(_application.Urls.Single()) { Host = "localhost" }.Uri;

    /// <summary>Starts the server in a state where all is well.</summary>
    /// <param name="monitor">Configured CRLs, if the usual one is not enough.</param>
    /// <param name="windowsAccounts">Whether Windows accounts can sign in.</param>
    public static async Task<Site> StartAsync(AuthorityMonitor? monitor = null, bool windowsAccounts = true)
    {
        var site = new Site
        {
            Monitor = monitor ?? new([CrlAddress], canRevoke: true, canReadRecords: true),
            Domain = windowsAccounts ? new LabDomain() : null,
        };
        site.World.Clock.Now = DateTimeOffset.UtcNow;
        var now = site.World.Clock.Now;
        site.Monitor.AcceptCrl(CrlAddress, now, "CN=Lab issuing authority", now.AddDays(-1), now.AddDays(6));
        site.Monitor.AcceptRecords(now);
        await site.StartServerAsync();
        return site;
    }

    /// <summary>Opens a browser session.</summary>
    public async Task<IPage> OpenAsync(
        Chrome chrome, string path = "/", string? identity = "operator", string language = "en-US",
        ColorScheme colors = ColorScheme.Light)
    {
        var context = await chrome.Browser.NewContextAsync(new()
        {
            IgnoreHTTPSErrors = true,
            Locale = language,
            TimezoneId = "Europe/Paris",
            ColorScheme = colors,
            ClientCertificates = identity is null ? null :
            [
                new() { Origin = Address.GetLeftPart(UriPartial.Authority), Cert = _identities[identity].Certificate, Key = _identities[identity].Key },
            ],
        });
        context.SetDefaultTimeout(Chrome.Timeout);
        _contexts.Add(context);
        var page = await context.NewPageAsync();
        page.Console += (_, message) =>
        {
            if (message.Type == "error")
            {
                Errors.Add($"{page.Url}: {message.Text}");
            }
        };
        page.PageError += (_, error) => Errors.Add($"{page.Url}: {error}");
        await page.GotoAsync(new Uri(Address, path).AbsoluteUri);

        // Either the interface, or the page that asks for an identity or explains why it was refused.
        await page.Locator(".top, .sign button").First.WaitForAsync();
        return page;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var context in _contexts)
        {
            await context.DisposeAsync();
        }

        await _application.DisposeAsync();
        World.Dispose();
        _folder.Delete(recursive: true);
    }

    /// <summary>Starts the API and the interface, with one client certificate for each role.</summary>
    private async Task StartServerAsync()
    {
        var server = Issue("localhost");
        await File.WriteAllBytesAsync(In("server.pem"), server.Certificate);
        await File.WriteAllBytesAsync(In("server.key"), server.Key);
        var clients = new List<ClientOptions>();
        foreach (var (name, roles) in new (string, Role[])[]
        {
            ("reader", [Role.Reader]), ("operator", [Role.Operator]), ("administrator", [Role.Administrator]),
            ("both", [Role.Operator, Role.Administrator]),
        })
        {
            _identities[name] = Issue(name);
            using var certificate = X509Certificate2.CreateFromPem(System.Text.Encoding.ASCII.GetString(_identities[name].Certificate));
            clients.Add(new()
            {
                Name = name,
                Fingerprint = "sha-256:" + certificate.GetCertHashString(HashAlgorithmName.SHA256),
                Roles = roles,
            });
        }

        _application = AdministrationHost.Build(
            new()
            {
                Listen = "127.0.0.1:0",
                Certificate = new() { CertificateFile = In("server.pem"), KeyFile = In("server.key") },
                Clients = clients,
            },
            ((SqliteTestStore)World.Store).Store, World.Service, Monitor, TimeProvider.System, NullLoggerFactory.Instance,
            Path.Combine(AppContext.BaseDirectory, "web"), Records, Domain, Services, Settings);
        await _application.StartAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>Creates a certificate and its key, in PEM.</summary>
    private (byte[] Certificate, byte[] Key) Issue(string name)
    {
        using var key = World.NewKey();
        var certificate = World.Authority.Issue(World.Request(key, $"CN={name}", name)).Certificate;
        return (
            System.Text.Encoding.ASCII.GetBytes(PemEncoding.WriteString("CERTIFICATE", certificate)),
            System.Text.Encoding.ASCII.GetBytes(key.ExportPkcs8PrivateKeyPem()));
    }

    /// <summary>Path of a file of this test.</summary>
    private string In(string name) => Path.Combine(_folder.FullName, name);
}

/// <summary>A server where the gateway is stopped and both services can be restarted.</summary>
internal sealed class LabServices : IServiceManager
{
    private readonly Dictionary<ManagedService, ManagedServiceState> _states = new()
    {
        [ManagedService.Gateway] = ManagedServiceState.Stopped,
        [ManagedService.Control] = ManagedServiceState.Running,
    };

    /// <summary>Services that were restarted.</summary>
    public List<ManagedService> Restarted { get; } = [];

    /// <summary>Whether Windows lets AegisEST restart the services.</summary>
    public bool Allowed { get; set; } = true;

    public IReadOnlyList<ServiceView> List() => [.. _states.Select(s => new ServiceView(s.Key, $"AegisEST.{s.Key}", s.Value, Allowed))];

    public Task RestartAsync(ManagedService service, CancellationToken cancellationToken)
    {
        Restarted.Add(service);
        _states[service] = ManagedServiceState.Running;
        return Task.CompletedTask;
    }
}

/// <summary>A domain with one operator, whose next answer can be kept waiting.</summary>
internal sealed class LabDomain : IDomainAccounts
{
    public const string Password = "a password of the lab";

    /// <summary>Lets the domain answer.</summary>
    public ManualResetEventSlim Ready { get; } = new(initialState: true);

    public DomainAnswer Check(string name, string password, string server)
    {
        Ready.Wait(TimeSpan.FromSeconds(30));
        return (name, password) == (@"LAB\alice", Password)
            ? new DomainAnswer.Accepted(name, [Role.Operator]) : new DomainAnswer.Refused();
    }
}

//===============================================================================================================
// Name        : Programs.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Starts the programs for the integration tests.
// Description : Prepares a temporary folder with certificates, a configuration and a database, and gives the
//               client of a device.
//===============================================================================================================

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AegisEST.CA;
using AegisEST.Channel;
using AegisEST.CLI;
using AegisEST.Gateway;
using AegisEST.Protocol;
using AegisEST.Service;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;

namespace AegisEST.Tests.Integration;

/// <summary>Files, commands and both programs, as an administrator would set them up.</summary>
internal sealed class Programs : IAsyncDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-");
    private readonly List<WebApplication> _running = [];

    /// <summary>
    /// Writes the certificates of the server and of the authority, as files that the programs will read.
    /// </summary>
    public Programs()
    {
        using var key = World.NewKey();
        var server = Authority.Issue(World.Request(key, "CN=localhost", "localhost")).Certificate;
        File.WriteAllText(In("ca.pem"), Pem([.. Authority.Chain]));
        File.WriteAllText(In("server.pem"), Pem(server, Authority.Chain[0]));
        File.WriteAllText(In("server.key"), key.ExportPkcs8PrivateKeyPem());
        Channel = new() { Address = OperatingSystem.IsWindows() ? $"aegisest-{Guid.NewGuid()}" : In("control.sock") };
    }

    public LabAuthority Authority { get; } = new(TimeProvider.System);

    public ChannelOptions Channel { get; set; }

    public string Database => In("test.db");

    /// <summary>Same device as in the other tests.</summary>
    public static object Inventory => new
    {
        profiles = new[]
        {
            new { name = "web", authorityProfile = "LabWeb", authorityFiles = new[] { "ca.pem" }, labels = new[] { "web" }, @default = true },
        },
        devices = new[]
        {
            new
            {
                name = "sw-lab-01",
                profiles = new[]
                {
                    new { profile = "web", subjects = new[] { "O=Example, CN=" + World.Dns }, dnsNames = new[] { World.Dns } },
                },
            },
        },
    };

    /// <summary>Path of a file of this test.</summary>
    public string In(string name) => Path.Combine(_folder.FullName, name);

    /// <summary>Runs a command as in a console.</summary>
    public static async Task<(int Code, string Output, string Error)> Command(params string[] arguments)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var code = await Commands.RunAsync(arguments, output, error);
        return (code, output.ToString(), error.ToString());
    }

    /// <summary>Writes an inventory file and imports it.</summary>
    public Task<(int Code, string Output, string Error)> Import(object content)
    {
        File.WriteAllText(In("inventory.json"), JsonSerializer.Serialize(content));
        return Command("import", Database, In("inventory.json"));
    }

    /// <summary>Opens enrollment with the command, and reads the code that it shows.</summary>
    public async Task<string> Open()
    {
        var (code, output, error) = await Command("enroll", Database, "sw-lab-01", "web");
        Assert.True(code == 0, error);
        return output.Split('\n').Single(l => l.StartsWith("Code:", StringComparison.Ordinal))["Code:".Length..].Trim();
    }

    /// <summary>Authority of the control program, simulated or real.</summary>
    public ICertificateRevoker? Revoker { get; set; }

    public AuthorityOptions? Revoking { get; set; }

    public SyslogOptions? Syslog { get; set; }

    public int? AuditRetentionDays { get; set; }

    /// <summary>Authority of the gateway, instead of the usual one.</summary>
    public ICertificateIssuer? Issuer { get; set; }

    /// <summary>Starts the control program.</summary>
    public Task<WebApplication> StartControl(params string[] crls) => Start(ControlHost.Build(
        new()
        {
            Database = Database,
            Channel = Channel,
            Crls = crls,
            Authority = Revoking,
            Syslog = Syslog,
            AuditRetentionDays = AuditRetentionDays,
        },
        Revoker));

    /// <summary>Starts the gateway on a free port, and gives the address of its EST service.</summary>
    public async Task<Uri> StartGateway(ChannelOptions? channel = null, string? adcs = null)
    {
        var gateway = await Start(GatewayHost.Build(
            new()
            {
                Listen = "127.0.0.1:0",
                Certificate = new() { CertificateFile = In("server.pem"), KeyFile = In("server.key") },
                Authority = new() { Adcs = adcs ?? "unused\\unused" },
                Channel = channel ?? Channel,
            },
            adcs is null ? Issuer ?? Authority : null));
        return new(new Uri(gateway.Urls.Single()), "/.well-known/est/");
    }

    /// <summary>Reads the database while the programs may be using it.</summary>
    public async Task<T> Read<T>(Func<StorageSession, T> read)
    {
        using var store = SqliteStore.Open(Database, TimeProvider.System);
        return await store.ChangeAsync(read, TestContext.Current.CancellationToken);
    }

    /// <summary>Gives the only active certificate, with its key.</summary>
    public async Task<X509Certificate2> Identity(ECDsa key)
    {
        var record = Assert.Single(await Read(s => s.ListActiveCertificates()));
        using var certificate = X509CertificateLoader.LoadCertificate(record.Der);
        using var joined = certificate.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Renews, and waits first for the control program to have read the CRL.</summary>
    public static async Task<HttpStatusCode> Renew(HttpClient client, byte[] request)
    {
        for (var attempt = 0; ; attempt++)
        {
            var response = await client.SendAsync(Post("simplereenroll", request), TestContext.Current.CancellationToken);
            if (response.StatusCode != HttpStatusCode.ServiceUnavailable || attempt == 50)
            {
                return response.StatusCode;
            }

            await Task.Delay(100, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>Creates the client of a device. It only trusts the authority of this test.</summary>
    public HttpClient Client(
        Uri address, X509Certificate2? identity = null, ICredentials? credentials = null, IPAddress? source = null) =>
        new(new Reconnection(new SocketsHttpHandler
        {
            ConnectCallback = source is null ? null : (context, _) => SilentConnections.Connect(source, context.DnsEndPoint.Port),
            Credentials = credentials,
            SslOptions = new()
            {
                ClientCertificates = identity is null ? null : [identity],
                RemoteCertificateValidationCallback = (_, certificate, _, _) => IsFromAuthority(certificate),
            },
        }))
        { BaseAddress = address };

    /// <summary>
    /// Connects again after a mistake of .NET on Windows. Its TLS cache is cleaned each time 32 more certificates are in
    /// it, and can then close a key that another connection has just taken. Only these tests, which run together, use so
    /// many certificates in one program. Nothing was sent yet: the request can be sent again.
    /// </summary>
    private sealed class Reconnection(HttpMessageHandler next) : DelegatingHandler(next)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    return await base.SendAsync(request, cancellationToken);
                }
                catch (HttpRequestException e) when (e.InnerException is ObjectDisposedException && attempt < 3)
                {
                    // The next connection takes another key.
                }
            }
        }
    }

    /// <summary>
    /// Whether the authority of this test signed the certificate of a server. The chain that the server sends is not used:
    /// Windows takes it from a store of the computer, which all the tests change at the same time, so that a certificate
    /// can be missing. The tests of the protocol check that chain, with one server.
    /// </summary>
    private bool IsFromAuthority(X509Certificate? certificate)
    {
        using var leaf = X509CertificateLoader.LoadCertificate(certificate!.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificate(Authority.Chain[^1]));
        chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificate(Authority.Chain[0]));
        return chain.Build(leaf);
    }

    /// <summary>Writes an EST request, with a code if one is given.</summary>
    public static HttpRequestMessage Post(string path, byte[] request, string? code = null)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new ByteArrayContent(EstBase64.Encode(request)),
        };
        message.Content.Headers.ContentType = new(EstMediaTypes.Pkcs10);
        message.Headers.Authorization = code is null ? null : new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"sw-lab-01:{code}")));
        return message;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var program in _running)
        {
            await program.DisposeAsync();
        }

        Authority.Dispose();
        _folder.Delete(recursive: true);
    }

    /// <summary>Writes certificates in PEM.</summary>
    private static string Pem(params byte[][] certificates) =>
        string.Join('\n', certificates.Select(c => PemEncoding.WriteString("CERTIFICATE", c)));

    /// <summary>Starts a program, which is stopped at the end of the test.</summary>
    private async Task<WebApplication> Start(WebApplication program)
    {
        _running.Add(program);
        await program.StartAsync(TestContext.Current.CancellationToken);
        return program;
    }
}

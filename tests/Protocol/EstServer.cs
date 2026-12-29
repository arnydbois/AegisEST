//===============================================================================================================
// Name        : EstServer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : EST server for the tests.
// Description : Real HTTPS connection on this computer, with a simulated authority, a store in memory and a log
//               that can be read.
//===============================================================================================================

using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Gateway;
using AegisEST.Protocol;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AegisEST.Tests.Protocol;

/// <summary>Real HTTPS listener on the loopback address, with the lab authority behind it.</summary>
internal sealed class EstServer : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly X509Certificate2 _certificate;

    private EstServer(World world, IEnrollmentDecisions? decisions, ICertificateIssuer? issuer)
    {
        World = world;
        world.Clock.Now = DateTimeOffset.UtcNow;
        using var key = World.NewKey();
        _certificate = WithKey(
            world.Authority.Issue(World.Request(key, "CN=localhost", "localhost")).Certificate, key);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders().AddProvider(Log).SetMinimumLevel(LogLevel.Trace);
        builder.Services.AddSingleton(decisions ?? world.Service).AddSingleton(issuer ?? world.Authority)
            .AddSingleton<EstHandler>();
        builder.WebHost.ConfigureKestrel(k => k.ListenEst(
            new(IPAddress.Loopback, 0), _certificate, [X509CertificateLoader.LoadCertificate(world.Authority.Chain[0])]));
        _application = builder.Build();
        _application.Run(_application.Services.GetRequiredService<EstHandler>().HandleAsync);
    }

    /// <summary>Devices, authority and decisions behind this server.</summary>
    public World World { get; }

    /// <summary>Log, to check that it holds no secret.</summary>
    public LogStore Log { get; } = new();

    public Uri Address => new(_application.Urls.Single());

    /// <summary>Starts a server. A test can replace the decisions or the authority, to make them fail.</summary>
    public static async Task<EstServer> Start(
        World world, IEnrollmentDecisions? decisions = null, ICertificateIssuer? issuer = null)
    {
        var server = new EstServer(world, decisions, issuer);
        await server._application.StartAsync(TestContext.Current.CancellationToken);
        return server;
    }

    /// <summary>Joins a certificate and its key.</summary>
    public static X509Certificate2 WithKey(byte[] certificate, ECDsa key)
    {
        using var loaded = X509CertificateLoader.LoadCertificate(certificate);
        using var joined = loaded.CopyWithPrivateKey(key);

        // Windows cannot use a key that only exists in memory for TLS.
        return X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Creates the client of a device, with the chosen version of TLS.</summary>
    public HttpClient Client(
        SslProtocols protocol = SslProtocols.Tls13, X509Certificate2? certificate = null, IPAddress? source = null) =>
        new(new SocketsHttpHandler
        {
            ConnectCallback = source is null ? null : (context, _) => SilentConnections.Connect(source, context.DnsEndPoint.Port),
            SslOptions = new()
            {
                EnabledSslProtocols = protocol,
                ClientCertificates = certificate is null ? null : [certificate],
                RemoteCertificateValidationCallback = IsExpectedServer,
            },
        })
        { BaseAddress = new(Address, "/.well-known/est/") };

    /// <summary>Checks that the server shows its certificate and its intermediate.</summary>
    public bool IsExpectedServer(object _, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        certificate!.GetRawCertData().AsSpan().SequenceEqual(_certificate.RawData)
        && chain!.ChainPolicy.ExtraStore.Any(c => c.RawData.AsSpan().SequenceEqual(World.Authority.Chain[0]));

    public async ValueTask DisposeAsync()
    {
        await _application.DisposeAsync();
        _certificate.Dispose();
    }

    /// <summary>Writes an EST request, with a name and a code if they are given.</summary>
    public static HttpRequestMessage Post(string path, byte[] request, string? code = null, string name = "sw-lab-01")
    {
        var message = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new ByteArrayContent(EstBase64.Encode(request)),
        };
        message.Content.Headers.ContentType = new(EstMediaTypes.Pkcs10);
        if (code is not null)
        {
            message.Headers.Authorization = new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{name}:{code}")));
        }

        return message;
    }

    /// <summary>Reads a certs-only response with the CMS implementation of the platform.</summary>
    public static async Task<IReadOnlyList<byte[]>> ReadCertificates(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var cms = new SignedCms();
        cms.Decode(Convert.FromBase64String(await response.Content.ReadAsStringAsync()));
        return [.. cms.Certificates.Select(c => c.RawData)];
    }
}

/// <summary>Keeps everything the server writes to its log.</summary>
internal sealed class LogStore : ILoggerProvider, ILogger
{
    private readonly System.Collections.Concurrent.ConcurrentQueue<string> _lines = new();

    public string Text => string.Join('\n', _lines);

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) =>
        _lines.Enqueue($"{formatter(state, exception)} {exception}");

    public void Dispose()
    {
    }
}

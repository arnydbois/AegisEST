using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.CA.ADCS;
using AegisEST.Channel;
using AegisEST.Enrollment;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AegisEST.Gateway;

/// <summary>Configuration of the gateway.</summary>
public sealed record GatewayOptions
{
    /// <summary>Address and port, such as <c>192.0.2.1:443</c>.</summary>
    public required string Listen { get; init; }

    /// <summary>Certificate of the server.</summary>
    public required ServerCertificateOptions Certificate { get; init; }

    /// <summary>Authority that issues the certificates.</summary>
    public required AuthorityOptions Authority { get; init; }

    /// <summary>Channel to the control process.</summary>
    public required ChannelOptions Channel { get; init; }
}

/// <summary>Authority that receives the requests.</summary>
public sealed record AuthorityOptions
{
    /// <summary>AD CS authority, as <c>server\name of the authority</c>.</summary>
    public required string Adcs { get; init; }
}

/// <summary>Where to find the certificate of the server: in the Windows store, or in two PEM files.</summary>
public sealed record ServerCertificateOptions
{
    /// <summary>SHA-1 thumbprint, as Windows shows it, of a certificate in the Personal store of the computer.</summary>
    public string? Thumbprint { get; init; }

    /// <summary>PEM file with the certificate, followed by its intermediates.</summary>
    public string? CertificateFile { get; init; }

    /// <summary>PEM file with the private key. Only the account of the gateway should be able to read it.</summary>
    public string? KeyFile { get; init; }

    /// <summary>Loads the certificate and its intermediates.</summary>
    /// <exception cref="InvalidDataException">The certificate cannot be used.</exception>
    public (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) Load()
    {
        var found = (Thumbprint, CertificateFile, KeyFile) switch
        {
            ({ } thumbprint, null, null) => LoadFromStore(thumbprint),
            (null, { } certificate, { } key) => LoadFromFiles(certificate, key),
            _ => throw new InvalidDataException(
                "The server certificate needs either a thumbprint, or a certificate file and a key file."),
        };
        if (!found.Certificate.HasPrivateKey)
        {
            throw new InvalidDataException("The private key of the server certificate is missing.");
        }

        return found;
    }

    private static (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) LoadFromStore(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var normalized = string.Concat(thumbprint.Where(char.IsAsciiHexDigit));
        var certificate = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false)
            .FirstOrDefault()
            ?? throw new InvalidDataException("No certificate in the store has this thumbprint.");

        // Windows adds the intermediates by itself.
        return (certificate, []);
    }

    private static (X509Certificate2 Certificate, X509Certificate2Collection Intermediates) LoadFromFiles(string certificateFile, string keyFile)
    {
        try
        {
            var all = new X509Certificate2Collection();
            all.ImportFromPemFile(certificateFile);
            using var certificate = X509Certificate2.CreateFromPemFile(certificateFile, keyFile);
            all.RemoveAt(0);

            // Windows cannot use a key that only exists in memory for TLS.
            return (X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null), all);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new InvalidDataException($"The server certificate cannot be read: {e.Message}", e);
        }
    }
}

/// <summary>Builds the gateway.</summary>
public static class GatewayHost
{
    private static readonly TimeSpan ControlTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="issuer">Authority to use instead of the configured one, for tests.</param>
    public static WebApplication Build(GatewayOptions options, ICertificateIssuer? issuer = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IPEndPoint.TryParse(options.Listen, out var endpoint)
            || !options.Listen.EndsWith($":{endpoint.Port}", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The listening address must be an IP address and a port.");
        }

        var (certificate, intermediates) = options.Certificate.Load();
        var builder = LocalTransport.CreateBuilder("AegisEST.Gateway");
        builder.Services
            .AddSingleton(s => issuer ?? CreateIssuer(options.Authority, s))
            .AddSingleton<IEnrollmentDecisions>(_ => new RemoteDecisions(options.Channel, ControlTimeout))
            .AddSingleton<EstHandler>();
        builder.WebHost.ConfigureKestrel(k => k.ListenEst(endpoint, certificate, intermediates));
        var application = builder.Build();
        application.Run(application.Services.GetRequiredService<EstHandler>().HandleAsync);
        return application;
    }

    private static AdcsIssuer CreateIssuer(AuthorityOptions options, IServiceProvider services) =>
        OperatingSystem.IsWindows()
            ? new(options.Adcs, services.GetRequiredService<ILogger<AdcsIssuer>>())
            : throw new InvalidDataException("AD CS can only be reached from Windows.");
}

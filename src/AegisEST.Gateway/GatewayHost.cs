//===============================================================================================================
// Name        : GatewayHost.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Builds the gateway.
// Description : Settings and components of the only program that the devices can reach. It has no access to the
//               database, and cannot revoke.
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.CA.ADCS;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Security;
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
    public required CertificateOptions Certificate { get; init; }

    /// <summary>Authority that issues the certificates.</summary>
    public required AuthorityOptions Authority { get; init; }

    /// <summary>Channel to the control process.</summary>
    public required ChannelOptions Channel { get; init; }

    /// <summary>Files that receive the technical log. Without them, it goes to the Windows event log or the console.</summary>
    public LogOptions? Logs { get; init; }
}

/// <summary>Builds the gateway.</summary>
public static class GatewayHost
{
    /// <summary>Longest wait for a decision.</summary>
    private static readonly TimeSpan ControlTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="issuer">Authority to use instead of the configured one, for tests.</param>
    public static WebApplication Build(GatewayOptions options, ICertificateIssuer? issuer = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Without its port, an address would be accepted with the port 0, which means any free port.
        if (!IPEndPoint.TryParse(options.Listen, out var endpoint)
            || !options.Listen.EndsWith($":{endpoint.Port}", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The listening address must be an IP address and a port.");
        }

        var (certificate, intermediates) = options.Certificate.Load();
        var builder = LocalTransport.CreateBuilder("AegisEST.Gateway", options.Logs);
        builder.Services
            .AddSingleton(s => issuer ?? CreateIssuer(options.Authority, s))
            // The gateway has no database: every decision comes from the other process.
            .AddSingleton<IEnrollmentDecisions>(_ => new RemoteDecisions(options.Channel, ControlTimeout))
            .AddSingleton<EstHandler>();
        builder.WebHost.ConfigureKestrel(k => k.ListenEst(endpoint, certificate, intermediates));
        var application = builder.Build();
        application.Run(application.Services.GetRequiredService<EstHandler>().HandleAsync);
        return application;
    }

    /// <summary>Connects to the configured authority.</summary>
    private static AdcsIssuer CreateIssuer(AuthorityOptions options, IServiceProvider services) =>
        OperatingSystem.IsWindows()
            ? new(options.Adcs, services.GetRequiredService<ILogger<AdcsIssuer>>())
            : throw new InvalidDataException("AD CS can only be reached from Windows.");
}

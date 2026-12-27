//===============================================================================================================
// Name        : PublisherHost.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Builds the CRL publisher.
// Description : Settings and components of the program. It runs on the server of the authority, opens no port
//               and receives no order.
//===============================================================================================================

using AegisEST.CA;
using AegisEST.CA.ADCS;
using AegisEST.Channel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.CrlPublisher;

/// <summary>Configuration of the publisher.</summary>
public sealed record PublisherOptions
{
    /// <summary>Authority whose CRL is published.</summary>
    public required AuthorityOptions Authority { get; init; }

    /// <summary>Files that receive the technical log. Without them, it goes to the Windows event log or the console.</summary>
    public LogOptions? Logs { get; init; }
}

/// <summary>Builds the publisher. It opens no port, and talks to the authority only.</summary>
public static class PublisherHost
{
    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="publisher">Authority to use instead of the configured one, for tests.</param>
    public static IHost Build(PublisherOptions options, ICrlPublisher? publisher = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        // An empty builder reads no other configuration file or variable.
        var builder = Host.CreateEmptyApplicationBuilder(null);
        builder.Logging.AddConsole().AddFiles(options.Logs, "AegisEST.CrlPublisher");
        builder.Services
            .AddWindowsService(s => s.ServiceName = "AegisEST.CrlPublisher")
            .AddSingleton(TimeProvider.System)
            .AddSingleton(publisher ?? Create(options.Authority))
            .AddHostedService<CrlPublication>();
        return builder.Build();
    }

    /// <summary>Connects to the configured authority.</summary>
    private static AdcsCrlPublisher Create(AuthorityOptions options) =>
        OperatingSystem.IsWindows() ? new(options.Adcs)
        : throw new InvalidDataException("AD CS can only be reached from Windows.");
}

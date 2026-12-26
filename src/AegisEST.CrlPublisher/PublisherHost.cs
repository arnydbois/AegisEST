using AegisEST.CA;
using AegisEST.CA.ADCS;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.CrlPublisher;

/// <summary>Configuration of the publisher.</summary>
public sealed record PublisherOptions
{
    /// <summary>Authority whose CRL is published.</summary>
    public required AuthorityOptions Authority { get; init; }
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
        var builder = Host.CreateEmptyApplicationBuilder(null);
        builder.Logging.AddConsole();
        builder.Services
            .AddWindowsService(s => s.ServiceName = "AegisEST.CrlPublisher")
            .AddSingleton(TimeProvider.System)
            .AddSingleton(publisher ?? Create(options.Authority))
            .AddHostedService<CrlPublication>();
        return builder.Build();
    }

    private static AdcsCrlPublisher Create(AuthorityOptions options) =>
        OperatingSystem.IsWindows() ? new(options.Adcs)
        : throw new InvalidDataException("AD CS can only be reached from Windows.");
}

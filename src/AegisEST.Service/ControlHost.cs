using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace AegisEST.Service;

/// <summary>Configuration of the control process.</summary>
public sealed record ControlOptions
{
    /// <summary>Path of the database.</summary>
    public required string Database { get; init; }

    /// <summary>Channel on which the gateway asks its questions.</summary>
    public required ChannelOptions Channel { get; init; }

    /// <summary>
    /// Addresses of the CRLs: HTTP, HTTPS or the absolute path of a file. Without them, every renewal is refused.
    /// </summary>
    public IReadOnlyList<string> Crls { get; init; } = [];
}

/// <summary>Builds the control process.</summary>
public static class ControlHost
{
    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    public static WebApplication Build(ControlOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Crls.FirstOrDefault(a => !CrlReader.IsSupported(a)) is { } address)
        {
            throw new InvalidDataException($"{address} is not a supported CRL address.");
        }

        var builder = LocalTransport.CreateBuilder("AegisEST.Service");
        builder.Services
            .AddSingleton(TimeProvider.System)
            .AddSingleton(new EnrollmentSettings())
            .AddSingleton(options)
            .AddSingleton<RevocationLists>()
            .AddSingleton<IRevocationStatus>(s => s.GetRequiredService<RevocationLists>())
            .AddSingleton(_ => SqliteStore.Open(options.Database, TimeProvider.System))
            .AddSingleton<IEnrollmentStore>(s => s.GetRequiredService<SqliteStore>())
            .AddHostedService<CrlRefresh>()
            .AddSingleton<IEnrollmentDecisions, EnrollmentService>();
        builder.AddDecisionsServer(options.Channel);
        var application = builder.Build();

        // Opened now, so that a problem with the database stops the program at once.
        application.Services.GetRequiredService<IEnrollmentStore>();
        application.MapDecisions();
        application.Lifetime.ApplicationStarted.Register(() => LocalTransport.ProtectSocket(options.Channel));
        return application;
    }
}

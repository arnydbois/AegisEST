using System.Security.Cryptography.X509Certificates;
using AegisEST.Channel;
using AegisEST.Enrollment;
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
}

/// <summary>Builds the control process.</summary>
public static class ControlHost
{
    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="revocation">Last verified CRL.</param>
    public static WebApplication Build(ControlOptions options, IRevocationStatus revocation)
    {
        ArgumentNullException.ThrowIfNull(options);
        var builder = LocalTransport.CreateBuilder("AegisEST.Service");
        builder.Services
            .AddSingleton(TimeProvider.System)
            .AddSingleton(new EnrollmentSettings())
            .AddSingleton(revocation)
            .AddSingleton<IEnrollmentStore>(_ => SqliteStore.Open(options.Database, TimeProvider.System))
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

/// <summary>Used until AegisEST can download CRLs. Renewals are refused, as the design requires without a CRL.</summary>
internal sealed class NoCrl : IRevocationStatus
{
    public RevocationAnswer Check(X509Certificate2 certificate) => RevocationAnswer.Unknown;
}

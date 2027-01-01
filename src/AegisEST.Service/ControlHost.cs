//===============================================================================================================
// Name        : ControlHost.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Builds the control program.
// Description : Settings and components of the program that owns the database: decisions, revocations, reading
//               of the CRLs and of the records, syslog and administration API.
//===============================================================================================================

using AegisEST.API;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.CA.ADCS;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>Configuration of the control process.</summary>
public sealed record ControlOptions
{
    /// <summary>Path of the database.</summary>
    public required string Database { get; init; }

    /// <summary>Channel on which the gateway asks its questions.</summary>
    public required ChannelOptions Channel { get; init; }

    /// <summary>Authority that revokes the certificates. Without it, revocations wait in the database.</summary>
    public AuthorityOptions? Authority { get; init; }

    /// <summary>
    /// Addresses of the CRLs: HTTP, HTTPS or the absolute path of a file. Without them, every renewal is refused.
    /// </summary>
    public IReadOnlyList<string> Crls { get; init; } = [];

    /// <summary>
    /// Addresses of the delta CRLs, written like the others. Each one completes the CRL of the same authority key.
    /// </summary>
    public IReadOnlyList<string> DeltaCrls { get; init; } = [];

    /// <summary>Server that receives a copy of the audit log.</summary>
    public SyslogOptions? Syslog { get; init; }

    /// <summary>
    /// Days during which the events of the audit log are kept, from 30 to 36500. Without it, they are never removed.
    /// </summary>
    public int? AuditRetentionDays { get; init; }

    /// <summary>Administration API. Without it, only the command can be used.</summary>
    public AdministrationOptions? Administration { get; init; }

    /// <summary>Files that receive the technical log. Without them, it goes to the Windows event log or the console.</summary>
    public LogOptions? Logs { get; init; }
}

/// <summary>Builds the control process.</summary>
public static class ControlHost
{
    /// <summary>Prepares the program without starting it.</summary>
    /// <param name="options">Configuration.</param>
    /// <param name="revoker">Authority to use instead of the configured one, for tests.</param>
    /// <param name="reader">Records to use instead of those of the configured authority, for tests.</param>
    /// <param name="settings">Durations and limits to use instead of the documented ones, for tests.</param>
    public static WebApplication Build(
        ControlOptions options, ICertificateRevoker? revoker = null, IAuthorityReader? reader = null,
        EnrollmentSettings? settings = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Crls.Concat(options.DeltaCrls).FirstOrDefault(a => !CrlReader.IsSupported(a)) is { } address)
        {
            throw new InvalidDataException($"{address} is not a supported CRL address.");
        }

        if (options.Crls.Intersect(options.DeltaCrls).FirstOrDefault() is { } both)
        {
            throw new InvalidDataException($"{both} cannot be both a complete CRL and a delta CRL.");
        }

        if (options.Crls.Count == 0 && options.DeltaCrls.Count > 0)
        {
            throw new InvalidDataException("A delta CRL needs the address of the complete CRL, in crls.");
        }

        if (options.AuditRetentionDays is < 30 or > 36500)
        {
            throw new InvalidDataException("The audit log can be kept from 30 to 36500 days.");
        }

        var builder = LocalTransport.CreateBuilder("AegisEST.Service", options.Logs);

        // Opened now, so that a problem with the database stops the program at once, and because it holds the settings
        // changed from the web interface.
        var store = SqliteStore.Open(options.Database, TimeProvider.System);
        try
        {
            return Build(builder, options, store, revoker, reader, settings ?? new());
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    /// <summary>Prepares the program with the settings of the database.</summary>
    private static WebApplication Build(
        WebApplicationBuilder builder, ControlOptions file, SqliteStore store, ICertificateRevoker? revoker,
        IAuthorityReader? reader, EnrollmentSettings settings)
    {
        var (options, messages) = store.ChangeAsync(s => ControlSettings.Merge(file, s), CancellationToken.None)
            .GetAwaiter().GetResult();

        // One object of each kind for the whole program: the lists of revocations and the counters of failures are in
        // memory, and must be shared by every request.
        builder.Services
            .AddSingleton(TimeProvider.System)
            .AddSingleton(settings)
            .AddSingleton(options)
            .AddSingleton<RevocationLists>()
            .AddSingleton<IRevocationStatus>(s => s.GetRequiredService<RevocationLists>())
            .AddSingleton(s => new AuthorityMonitor(
                options.Crls, s.GetService<ICertificateRevoker>() is not null,
                s.GetService<IAuthorityReader>() is not null, options.DeltaCrls))
            .AddSingleton(_ => store)
            .AddSingleton<IEnrollmentStore>(s => s.GetRequiredService<SqliteStore>())
            .AddHostedService<CrlRefresh>()
            .AddHostedService<RevocationRun>()
            .AddHostedService<RecordsRun>()
            .AddHostedService<SyslogRun>()
            .AddHostedService<RetentionRun>()
            .AddSingleton<EnrollmentService>()
            .AddSingleton<IEnrollmentDecisions>(s => s.GetRequiredService<EnrollmentService>());
        if (options.Administration is { } administration)
        {
            builder.Services.AddSingleton(administration).AddSingleton<AdministrationRun>()
                .AddHostedService(s => s.GetRequiredService<AdministrationRun>())
                .AddSingleton<IProgramSettings>(s => new ControlSettings(
                    file, options, administration, store, TimeProvider.System, s.GetService<SyslogSender>()));

            // In a console, nothing would start the program again.
            if (OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService())
            {
                builder.Services.AddSingleton<IServiceManager>(new WindowsServiceManager(TimeProvider.System));
            }
        }

        if (options.Syslog is { } syslog)
        {
            builder.Services.AddSingleton(syslog.CreateSender());
        }

        if ((revoker ?? CreateRevoker(options.Authority)) is { } authority)
        {
            builder.Services.AddSingleton(authority);
        }

        if ((reader ?? CreateReader(options.Authority)) is { } records)
        {
            builder.Services.AddSingleton(records);
        }

        builder.AddDecisionsServer(options.Channel);
        var application = builder.Build();

        // Asked for now, so that the program closes the database when it stops.
        application.Services.GetRequiredService<IEnrollmentStore>();
        var logger = application.Services.GetRequiredService<ILogger<ControlSettings>>();
        foreach (var write in messages)
        {
            write(logger);
        }

        application.MapDecisions();
        application.Lifetime.ApplicationStarted.Register(() => LocalTransport.ProtectSocket(options.Channel));
        return application;
    }

    /// <summary>
    /// Connects to the records of the configured authority. They are optional, unlike the revocations.
    /// </summary>
    private static AdcsReader? CreateReader(AuthorityOptions? options) =>
        options is not null && OperatingSystem.IsWindows() ? new(options.Adcs) : null;

    /// <summary>Connects to the configured authority to revoke certificates.</summary>
    private static AdcsRevoker? CreateRevoker(AuthorityOptions? options) => options is null ? null
        : OperatingSystem.IsWindows() ? new(options.Adcs)
        : throw new InvalidDataException("AD CS can only be reached from Windows.");
}

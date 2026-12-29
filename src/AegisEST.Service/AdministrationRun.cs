//===============================================================================================================
// Name        : AdministrationRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Runs the administration API with the control program.
// Description : Starts and stops it as an application of its own, so that the channel of the gateway and the
//               network of the operators never meet.
//===============================================================================================================

using AegisEST.API;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>
/// Runs the administration API in the control program, but as an application of its own: nothing that the gateway can
/// ask for is reachable from the network, and the gateway cannot reach the API.
/// </summary>
internal sealed class AdministrationRun : IHostedService, IAsyncDisposable
{
    private readonly WebApplication _application;

    /// <summary>Prepares the API. A wrong setting is an exception, so that the program does not start.</summary>
    public AdministrationRun(
        AdministrationOptions options, SqliteStore store, EnrollmentService enrollments, AuthorityMonitor monitor,
        TimeProvider clock, ILoggerFactory logs, IAuthorityReader? records = null, IServiceManager? services = null,
        IProgramSettings? settings = null) => _application = AdministrationHost.Build(
        options, store, enrollments, monitor, clock, logs, Path.Combine(AppContext.BaseDirectory, "web"), records,
        services: services, settings: settings);

    /// <summary>Address in use, once started.</summary>
    internal Uri Address => new(_application.Urls.Single());

    // Started and stopped with the control program that contains it.
    public Task StartAsync(CancellationToken cancellationToken) => _application.StartAsync(cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken) => _application.StopAsync(cancellationToken);

    public ValueTask DisposeAsync() => _application.DisposeAsync();
}

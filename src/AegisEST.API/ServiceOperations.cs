//===============================================================================================================
// Name        : ServiceOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Operations on the services of AegisEST.
// Description : - Reading: any role.
//               - Restart: the administrators, recorded in the audit log.
//===============================================================================================================

using System.Text.Json;
using AegisEST.Audit;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace AegisEST.API;

/// <summary>State and restart of the programs of AegisEST.</summary>
/// <param name="store">Database, for the audit log.</param>
/// <param name="services">Services of the server, or nothing when the programs do not run as services.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log of the program.</param>
internal sealed partial class ServiceOperations(
    SqliteStore store, IServiceManager? services, TimeProvider clock, ILogger<ServiceOperations> logger)
{
    /// <summary>Adds the operations.</summary>
    public void Map(RouteGroupBuilder api)
    {
        api.MapGet("/services", List).WithName("listServices").WithTags("Services")
            .WithSummary("Lists the programs of AegisEST on this server. Empty when they do not run as services.");
        api.MapPost("/services/{service}/restart", RestartAsync).WithName("restartService").WithTags("Services")
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Administrator)))
            .Produces(204).ProducesProblem(404).ProducesProblem(409).ProducesProblem(503)
            .WithSummary("Restarts a program, or starts it. The API stops for a moment when it restarts its own.");
    }

    /// <summary>Lists the services.</summary>
    private Ok<IReadOnlyList<ServiceView>> List() => TypedResults.Ok(services?.List() ?? []);

    /// <summary>Restarts a service, and records who asked for it.</summary>
    private async Task<Results<NoContent, ProblemHttpResult>> RestartAsync(string service, HttpContext context)
    {
        // The identifiers are compared as they are written in the answers: a number is not an identifier.
        var found = services?.List().FirstOrDefault(s => JsonNamingPolicy.CamelCase.ConvertName(s.Id.ToString()) == service);
        if (found is null || found.State == ManagedServiceState.NotInstalled)
        {
            return Problems.UnknownService;
        }

        if (!found.CanRestart)
        {
            return Problems.RestartNotPossible;
        }

        try
        {
            // A caller that leaves must not leave the service stopped.
            await services!.RestartAsync(found.Id, CancellationToken.None).ConfigureAwait(false);
        }
        catch (ServiceRestartException e)
        {
            LogFailure(logger, found.Name, e);
            await RecordAsync(AuditResult.Failed).ConfigureAwait(false);
            return Problems.RestartFailed;
        }

        await RecordAsync(AuditResult.Success).ConfigureAwait(false);
        return TypedResults.NoContent();

        Task RecordAsync(AuditResult result) => store.ChangeAsync(
            s =>
            {
                s.Record(new(clock.GetUtcNow(), Operations.Author(context), AuditAction.ServiceRestarted, result)
                {
                    Detail = found.Name,
                });
                return 0;
            },
            CancellationToken.None);
    }

    [LoggerMessage(EventId = 148, Level = LogLevel.Error, Message = "The service {Service} could not be restarted.")]
    private static partial void LogFailure(ILogger logger, string service, Exception exception);
}

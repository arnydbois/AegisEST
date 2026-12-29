//===============================================================================================================
// Name        : MaintenanceOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Backup of the database, check and export of the audit log.
// Description : - Backup: the administrators, recorded in the audit log. The file is sent to the caller, not kept.
//               - Check and export of the audit log: any role, because every role can already read it.
//===============================================================================================================

using System.Globalization;
using AegisEST.Audit;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;

namespace AegisEST.API;

/// <summary>What an administrator would otherwise do with the command, on the server.</summary>
internal sealed class MaintenanceOperations(SqliteStore store, TimeProvider clock)
{
    private const string Database = "application/vnd.sqlite3";
    private const string Lines = "application/jsonl";

    /// <summary>Adds the operations.</summary>
    public void Map(RouteGroupBuilder api)
    {
        api.MapPost("/backup", BackUpAsync).WithName("backUp").WithTags("Maintenance")
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Administrator)))
            .Produces<Stream>(200, Database)
            .WithSummary("Gives a copy of the database. AegisEST stops the issuance when it starts with this copy.");
        api.MapGet("/audit-check", CheckAsync).WithName("checkAuditLog").WithTags("Supervision")
            .WithSummary("Checks that no event of the audit log was changed, moved or removed.");
        api.MapGet("/audit-export", ExportAsync).WithName("exportAuditLog").WithTags("Supervision")
            .Produces<Stream>(200, Lines)
            .WithSummary("Gives the whole audit log, with one JSON object on each line.");
    }

    /// <summary>Copies the database, records it, and sends the copy.</summary>
    private async Task<FileStreamHttpResult> BackUpAsync(HttpContext context, CancellationToken cancellationToken)
    {
        var copy = await store.OpenBackupAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await store.ChangeAsync(
                s =>
                {
                    s.Record(new(
                        clock.GetUtcNow(), Operations.Author(context), AuditAction.DatabaseBackedUp, AuditResult.Success));
                    return 0;
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await copy.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return TypedResults.File(copy, Database, Name("aegisest", "db"));
    }

    /// <summary>Checks the log, and tells what a syslog server received, to compare the hashes.</summary>
    private async Task<Ok<AuditCheckView>> CheckAsync(CancellationToken cancellationToken)
    {
        var (events, sent) = await store.ChangeAsync(
            s => (s.ListAuditEvents(), s.ListSentPositions()), cancellationToken).ConfigureAwait(false);
        var check = AuditChain.Check(events);
        return TypedResults.Ok(new AuditCheckView(
            check.IsIntact, check.First, check.Last, check.LastHash,
            [.. sent.Select(p => new AuditSentView(p.Server, p.Sequence, p.At))]));
    }

    /// <summary>Sends the log, even if it was altered: it is evidence.</summary>
    private async Task<PushStreamHttpResult> ExportAsync(CancellationToken cancellationToken)
    {
        var events = await store.ChangeAsync(s => s.ListAuditEvents(), cancellationToken).ConfigureAwait(false);
        return TypedResults.Stream(
            async stream =>
            {
                // The export also writes in the ordinary way, which the server refuses on its own stream.
                var buffered = new BufferedStream(stream);
                await using (buffered.ConfigureAwait(false))
                {
                    await AuditExport.WriteAsync(events, buffered).ConfigureAwait(false);
                    await buffered.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            },
            Lines, Name("audit", "jsonl"));
    }

    /// <summary>Name of a file, with its date.</summary>
    private string Name(string kind, string extension) =>
        string.Create(CultureInfo.InvariantCulture, $"{kind}-{clock.GetUtcNow():yyyyMMddHHmmss}.{extension}");
}

/// <summary>Result of the check of the audit log.</summary>
/// <param name="Intact">Whether no event was changed, moved or removed.</param>
/// <param name="First">Number of the first event. It is more than 1 when the old events were removed.</param>
/// <param name="Last">Number of the last event found intact.</param>
/// <param name="LastHash">Hash of this event. Kept elsewhere, it shows later whether the end of the log was cut.</param>
/// <param name="Sent">What the syslog servers received.</param>
public sealed record AuditCheckView(bool Intact, long First, long Last, string LastHash, IReadOnlyList<AuditSentView> Sent);

/// <summary>Last event that a syslog server received.</summary>
/// <param name="Server">Address of the server.</param>
/// <param name="Sequence">Number of the event.</param>
/// <param name="At">Date on which it was sent.</param>
public sealed record AuditSentView(string Server, long Sequence, DateTimeOffset At);

using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>Reads the configured CRLs when the program starts, then regularly.</summary>
/// <param name="options">Configuration.</param>
/// <param name="store">Database, which holds the accepted authorities.</param>
/// <param name="lists">Receives the CRLs.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
internal sealed partial class CrlRefresh(
    ControlOptions options, SqliteStore store, RevocationLists lists, TimeProvider clock, ILogger<CrlRefresh> logger)
    : BackgroundService
{
    private static readonly TimeSpan Period = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan PeriodAfterFailure = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Crls.Count == 0)
        {
            LogNoAddress();
            return;
        }

        using var reader = new CrlReader();
        while (!stoppingToken.IsCancellationRequested)
        {
            // One authority that does not answer must not delay the others.
            var results = await Task.WhenAll(options.Crls.Select(a => RefreshAsync(reader, a, stoppingToken)))
                .ConfigureAwait(false);
            await Task.Delay(results.All(r => r) ? Period : PeriodAfterFailure, clock, stoppingToken)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private async Task<bool> RefreshAsync(CrlReader reader, string address, CancellationToken stoppingToken)
    {
        try
        {
            var crl = await reader.ReadAsync(address, stoppingToken).ConfigureAwait(false);
            var authorities = await store.ChangeAsync(s => s.ListAuthorities(), stoppingToken).ConfigureAwait(false);
            if (lists.Update(crl, authorities) is not { } problem)
            {
                return true;
            }

            LogRefused(address, problem);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // The last verified CRL stays in use until it expires, whatever fails here.
        catch (Exception e)
#pragma warning restore CA1031
        {
            LogUnreadable(address, e);
        }

        return false;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "No CRL address is configured: every renewal will be refused")]
    private partial void LogNoAddress();

    [LoggerMessage(Level = LogLevel.Error, Message = "The CRL at {Address} is refused. {Problem}")]
    private partial void LogRefused(string address, string problem);

    [LoggerMessage(Level = LogLevel.Error, Message = "The CRL at {Address} cannot be read")]
    private partial void LogUnreadable(string address, Exception exception);
}

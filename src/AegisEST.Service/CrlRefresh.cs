//===============================================================================================================
// Name        : CrlRefresh.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the CRLs regularly.
// Description : Every ten minutes, or every minute after a failure or while a revocation is awaited. The last
//               verified CRL stays in use until it expires.
//===============================================================================================================

using AegisEST.API;
using AegisEST.Inventory;
using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>
/// Reads the configured CRLs when the program starts, then regularly, and more often while a revocation is awaited.
/// </summary>
/// <param name="options">Configuration.</param>
/// <param name="store">Database, which holds the accepted authorities.</param>
/// <param name="lists">Receives the CRLs.</param>
/// <param name="monitor">Remembers the result for the operators.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
internal sealed partial class CrlRefresh(
    ControlOptions options, SqliteStore store, RevocationLists lists, AuthorityMonitor monitor, TimeProvider clock,
    ILogger<CrlRefresh> logger)
    : BackgroundService
{
    private static readonly TimeSpan Period = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Tick = TimeSpan.FromMinutes(1);

    private readonly CrlReader _reader = new();
    private DateTimeOffset? _readAt;

    /// <summary>Tells whether to read now: after a failure, after a while, or if a revocation is awaited.</summary>
    internal async Task<bool> IsDueAsync(CancellationToken cancellationToken) =>
        _readAt is not { } last || clock.GetUtcNow() >= last + Period
        || await store.ChangeAsync(
            s => s.ListUnfinishedRevocations(clock.GetUtcNow()).Any(c => c.State == CertificateState.Revoked),
            cancellationToken).ConfigureAwait(false);

    /// <summary>Reads every CRL.</summary>
    internal async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        // One authority that does not answer must not delay the others.
        var complete = await Task.WhenAll(options.Crls.Select(a => RefreshAsync(a, false, cancellationToken)))
            .ConfigureAwait(false);

        // Read afterwards: a delta CRL is only accepted if the complete one is known.
        var delta = await Task.WhenAll(options.DeltaCrls.Select(a => RefreshAsync(a, true, cancellationToken)))
            .ConfigureAwait(false);
        _readAt = complete.Concat(delta).All(r => r) ? clock.GetUtcNow() : null;
    }

    /// <inheritdoc/>
    public override void Dispose()
    {
        _reader.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Crls.Count == 0)
        {
            LogNoAddress();
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (await IsDueAsync(stoppingToken).ConfigureAwait(false))
                {
                    await RunOnceAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // This loop must never stop: without a valid CRL, every renewal is refused.
            catch (Exception e)
#pragma warning restore CA1031
            {
                LogFailure(e);
            }

            await Task.Delay(Tick, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>
    /// Reads one CRL and tells whether it was accepted. The accepted authorities are read each time, because a profile
    /// may have changed.
    /// </summary>
    private async Task<bool> RefreshAsync(string address, bool delta, CancellationToken stoppingToken)
    {
        try
        {
            var crl = await _reader.ReadAsync(address, stoppingToken).ConfigureAwait(false);
            var authorities = await store.ChangeAsync(s => s.ListAuthorities(), stoppingToken).ConfigureAwait(false);
            VerifiedCrl? verified;
            var problem = delta
                ? lists.UpdateDelta(crl, authorities, out verified)
                : lists.Update(crl, authorities, out verified);
            if (problem is null)
            {
                monitor.AcceptCrl(
                    address, clock.GetUtcNow(), verified!.Authority, verified.ThisUpdate, verified.NextUpdate);
                return true;
            }

            monitor.FailCrl(address, problem);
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
            monitor.FailCrl(address, e.Message);
            LogUnreadable(address, e);
        }

        return false;
    }

    [LoggerMessage(EventId = 101, Level = LogLevel.Warning,
        Message = "No CRL address is configured: every renewal will be refused")]
    private partial void LogNoAddress();

    [LoggerMessage(EventId = 102, Level = LogLevel.Error, Message = "The CRLs cannot be processed")]
    private partial void LogFailure(Exception exception);

    [LoggerMessage(EventId = 103, Level = LogLevel.Error, Message = "The CRL at {Address} is refused. {Problem}")]
    private partial void LogRefused(string address, string problem);

    [LoggerMessage(EventId = 104, Level = LogLevel.Error, Message = "The CRL at {Address} cannot be read")]
    private partial void LogUnreadable(string address, Exception exception);
}

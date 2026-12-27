//===============================================================================================================
// Name        : RetentionRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Removes the oldest events of the audit log.
// Description : Applies the configured retention period. Nothing is removed from an altered log, nor before the
//               syslog server has received it.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>Removes the events that are older than the retention period.</summary>
/// <param name="options">Configuration.</param>
/// <param name="store">Database.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
/// <param name="sender">Syslog server, or <see langword="null"/> if none is configured.</param>
internal sealed partial class RetentionRun(
    ControlOptions options, SqliteStore store, TimeProvider clock, ILogger<RetentionRun> logger,
    SyslogSender? sender = null)
    : BackgroundService
{
    private static readonly TimeSpan Period = TimeSpan.FromHours(1);

    // Each removal is an event too. With this margin, there is about one a week, not one an hour.
    private static readonly TimeSpan Margin = TimeSpan.FromDays(7);

    /// <summary>Removes what is too old now. A failure is an exception, and removes nothing.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        if (options.AuditRetentionDays is not { } days)
        {
            return;
        }

        var now = clock.GetUtcNow();
        var (removed, altered) = await store.ChangeAsync(
            s => Remove(s, now.AddDays(-days), now), cancellationToken).ConfigureAwait(false);
        if (altered is { } last)
        {
            LogAltered(last);
        }
        else if (removed is { } number)
        {
            LogRemoved(number, days);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (options.AuditRetentionDays is not null && !stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Whatever fails here, the events are kept and it is tried again.
            catch (Exception e)
#pragma warning restore CA1031
            {
                LogFailure(e);
            }

            await Task.Delay(Period, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>
    /// Removes the events before a date, in one transaction. Gives the last event removed, or the last intact one if
    /// the log was altered.
    /// </summary>
    private (long? Removed, long? Altered) Remove(StorageSession session, DateTimeOffset limit, DateTimeOffset now)
    {
        if (session.ListAuditEventsAfter(0, 1) is not [var first] || first.Entry.At >= limit - Margin)
        {
            return (null, null);
        }

        // The last event that the syslog server received stays, because SyslogRun compares it with the log.
        var before = sender is null ? long.MaxValue
            : session.ListSentPositions().FirstOrDefault(p => p.Server == sender.Server) is { } sent
                && session.IsInAuditLog(sent) ? sent.Sequence
            : 0;
        if (first.Sequence >= before)
        {
            return (null, null);
        }

        // The removal would destroy the evidence of an alteration, and make the rest look correct.
        var check = AuditChain.Check(session.ListAuditEvents());
        return check.IsIntact ? (session.RemoveAuditEvents(limit, before, now), null) : (null, check.Last);
    }

    [LoggerMessage(EventId = 134, Level = LogLevel.Information,
        Message = "The events of the audit log up to {Sequence} were removed: they are kept for {Days} days")]
    private partial void LogRemoved(long sequence, int days);

    [LoggerMessage(EventId = 135, Level = LogLevel.Critical,
        Message = "The audit log was ALTERED after event {Sequence}. The old events are kept as evidence")]
    private partial void LogAltered(long sequence);

    [LoggerMessage(EventId = 136, Level = LogLevel.Error,
        Message = "The old events of the audit log cannot be removed. They are kept and it will be tried again")]
    private partial void LogFailure(Exception exception);
}

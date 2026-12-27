//===============================================================================================================
// Name        : SyslogRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Copies the audit log to a syslog server.
// Description : Reads the settings of the server and sends the events in order. The database remembers the last
//               one that the server received.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Security;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>Syslog server that receives a copy of the audit log.</summary>
public sealed record SyslogOptions
{
    /// <summary>Name or address of the server, as in its certificate, and port if it is not 6514.</summary>
    public required string Server { get; init; }

    /// <summary>PEM file of the only authorities to accept, instead of those that the system trusts.</summary>
    public string? AuthorityFile { get; init; }

    /// <summary>Fingerprint of the only certificate to accept, such as <c>sha-256:0A:1B:…</c>.</summary>
    public string? Fingerprint { get; init; }

    /// <summary>Certificate that proves the identity of AegisEST, if the server asks for one.</summary>
    public CertificateOptions? Certificate { get; init; }

    /// <summary>Reads the options.</summary>
    /// <exception cref="InvalidDataException">An option is not valid.</exception>
    internal SyslogSender CreateSender()
    {
        // Read as an address, which handles names, IPv4, and IPv6 between brackets. Anything other than a host and a
        // port is refused.
        if (!Uri.TryCreate($"syslog://{Server}", UriKind.Absolute, out var address) || address.Host.Length == 0
            || address.Port == 0 || address.PathAndQuery is not ("" or "/") || address.UserInfo.Length > 0
            || Server.EndsWith('/'))
        {
            throw new InvalidDataException($"{Server} is not a valid syslog server address.");
        }

        if (AuthorityFile is not null && Fingerprint is not null)
        {
            throw new InvalidDataException("A syslog server is recognized by its authority or by its fingerprint, not both.");
        }

        return new(address.IdnHost, address.IsDefaultPort ? SyslogSender.DefaultPort : address.Port)
        {
            IsExpected = Fingerprint is null ? null : CertificateFingerprint.Parse(Fingerprint).Matches,
            Authorities = AuthorityFile is null ? null : ReadAuthorities(AuthorityFile),
            Identity = Certificate?.Load(),
        };
    }

    /// <summary>Reads the accepted authorities.</summary>
    private static X509Certificate2Collection ReadAuthorities(string file)
    {
        var authorities = new X509Certificate2Collection();
        try
        {
            authorities.ImportFromPemFile(file);
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException($"{file} cannot be read: {e.Message}", e);
        }

        return authorities.Count > 0 ? authorities : throw new InvalidDataException($"{file} holds no certificate.");
    }
}

/// <summary>
/// Sends the audit log to the syslog server. The database is the queue: an event is sent until the server receives it.
/// </summary>
/// <param name="store">Database.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
/// <param name="sender">Server, or <see langword="null"/> if none is configured.</param>
internal sealed partial class SyslogRun(
    SqliteStore store, TimeProvider clock, ILogger<SyslogRun> logger, SyslogSender? sender = null)
    : BackgroundService
{
    /// <summary>Most events sent on one connection.</summary>
    private const int GroupSize = 500;

    // A failure is written once in the log, then once an hour: a server that is stopped for a night must not fill it.
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan TickAfterFailure = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan ReminderPeriod = TimeSpan.FromHours(1);

    private DateTimeOffset? _reportedAt;

    /// <summary>Sends every event that the server has not received yet. A failure is an exception.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        while (sender is not null)
        {
            var (events, altered) = await store.ChangeAsync(s => ListWaiting(s, sender.Server), cancellationToken)
                .ConfigureAwait(false);
            if (altered is not null)
            {
                LogAltered(altered.Sequence, sender.Server);
            }

            if (events is not [.., var last])
            {
                return;
            }

            // The position is saved after the sending. If the program stops between the two, the events are sent twice,
            // never lost.
            await sender.SendAsync(events, cancellationToken).ConfigureAwait(false);
            await store.ChangeAsync(
                s =>
                {
                    s.Save(new SentPosition(sender.Server, last.Sequence, last.Hash, clock.GetUtcNow()));
                    return true;
                },
                cancellationToken).ConfigureAwait(false);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (sender is not null && !stoppingToken.IsCancellationRequested)
        {
            var wait = Tick;
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
                if (_reportedAt is not null)
                {
                    _reportedAt = null;
                    LogRecovered(sender.Server);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Whatever fails here, the events stay in the database and are sent again.
            catch (Exception e)
#pragma warning restore CA1031
            {
                wait = TickAfterFailure;
                var now = clock.GetUtcNow();
                if (_reportedAt is not { } reported || now >= reported + ReminderPeriod)
                {
                    _reportedAt = now;
                    LogFailure(sender.Server, e);
                }
            }

            await Task.Delay(wait, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>
    /// Lists the next events to send. If the last event sent is no longer in the log as it was, someone bypassed the
    /// database: the whole log is sent again, so that the server holds both versions.
    /// </summary>
    private static (IReadOnlyList<AuditEvent> Events, SentPosition? Altered) ListWaiting(
        StorageSession session, string server)
    {
        if (session.ListSentPositions().FirstOrDefault(p => p.Server == server) is not { } sent)
        {
            return (session.ListAuditEventsAfter(0, GroupSize), null);
        }

        if (session.IsInAuditLog(sent))
        {
            return (session.ListAuditEventsAfter(sent.Sequence, GroupSize), null);
        }

        // A server that was not used for a time can miss events that were removed since then: this is normal.
        var removed = session.FindStartAfterRemoval() is { } first && sent.Sequence < first.Sequence;
        return (session.ListAuditEventsAfter(0, GroupSize), removed ? null : sent);
    }

    [LoggerMessage(EventId = 131, Level = LogLevel.Error,
        Message = "The audit log cannot be sent to {Server}. The events are kept and will be sent again")]
    private partial void LogFailure(string server, Exception exception);

    [LoggerMessage(EventId = 132, Level = LogLevel.Information, Message = "The audit log is sent to {Server} again")]
    private partial void LogRecovered(string server);

    [LoggerMessage(EventId = 133, Level = LogLevel.Critical,
        Message = "The audit log was ALTERED: event {Sequence} is no longer the one that {Server} received")]
    private partial void LogAltered(long sequence, string server);
}

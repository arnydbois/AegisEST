//===============================================================================================================
// Name        : RecordsRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Compares the database with the records of the authority.
// Description : - Finds the result of the requests whose answer was lost.
//               - Reports the certificates that were issued without AegisEST.
//===============================================================================================================

using AegisEST.API;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>
/// Compares the database with the records of the authority: finds the results that were lost, and the certificates that
/// AegisEST should know but does not.
/// </summary>
/// <param name="options">Configuration.</param>
/// <param name="store">Database.</param>
/// <param name="enrollments">Decisions.</param>
/// <param name="monitor">Remembers the result for the operators.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
/// <param name="reader">Authority, or <see langword="null"/> if none is configured.</param>
internal sealed partial class RecordsRun(
    ControlOptions options, SqliteStore store, EnrollmentService enrollments, AuthorityMonitor monitor,
    TimeProvider clock, ILogger<RecordsRun> logger, IAuthorityReader? reader = null)
    : BackgroundService
{
    // Lost results are looked for at each tick, and unknown certificates at each period: the last day only, except once
    // a day, when every certificate is read.
    private static readonly TimeSpan Tick = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Period = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan FullPeriod = TimeSpan.FromDays(1);

    // A call to the authority can last, but not that long.
    private static readonly TimeSpan LongestCall = TimeSpan.FromMinutes(15);

    // After this time, the device is not expected to come back for its certificate.
    private static readonly TimeSpan LongestAbsence = TimeSpan.FromDays(1);

    // Names or numbers of the templates of AegisEST, as the authority writes them.
    private readonly HashSet<string> _templates = new(StringComparer.OrdinalIgnoreCase);

    private DateTimeOffset? _comparedAt;
    private DateTimeOffset? _fullyComparedAt;

    /// <summary>Does everything that is due now. A failure to read the records is an exception.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        if (reader is null)
        {
            return;
        }

        try
        {
            await RunOnceAsync(reader, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            monitor.FailRecords(e.Message);
            throw;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (await store.ChangeAsync(FindRestore, stoppingToken).ConfigureAwait(false) is not null)
        {
            LogRestored();
        }

        while (reader is not null && !stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Whatever fails here, nothing is concluded and it is tried again.
            catch (Exception e)
#pragma warning restore CA1031
            {
                LogFailure(e);
            }

            await Task.Delay(Tick, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    // AD CS writes serial numbers in lower case.
    /// <summary>Writes a serial number in one way, whatever its source.</summary>
    private static string Normalize(string serial) => serial.TrimStart('0').ToUpperInvariant();

    /// <summary>Looks for the lost results, then for the unknown certificates when it is time.</summary>
    private async Task RunOnceAsync(IAuthorityReader authority, CancellationToken cancellationToken)
    {
        await FindResultsAsync(authority, cancellationToken).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        if (_comparedAt is not { } last || now >= last + Period)
        {
            // Set first: a failure must not make the program read everything again each minute.
            _comparedAt = now;
            await FollowPendingAsync(authority, cancellationToken).ConfigureAwait(false);

            // A restored database may lack any certificate, not only those of the last day.
            var restored = await store.ChangeAsync(FindRestore, cancellationToken).ConfigureAwait(false);
            var full = restored is not null || _fullyComparedAt is not { } lastFull || now >= lastFull + FullPeriod;
            await CompareAsync(authority, full ? null : now - FullPeriod, cancellationToken).ConfigureAwait(false);
            _fullyComparedAt = full ? now : _fullyComparedAt;
            if (restored is not null
                && await store.ChangeAsync(s => ConfirmRecords(s, restored), cancellationToken).ConfigureAwait(false))
            {
                LogReadAfterRestore();
            }

            monitor.AcceptRecords(now);
        }
    }

    /// <summary>Finds the stop of a restored database that waits for the records, or nothing.</summary>
    private static IssuanceStop? FindRestore(StorageSession session) =>
        session.FindIssuanceStop() is { Restore: RestoreState.RecordsNotRead } stop ? stop : null;

    /// <summary>
    /// Allows an administrator to resume the issuance, unless something else happened while the records were read.
    /// </summary>
    private static bool ConfirmRecords(StorageSession session, IssuanceStop expected)
    {
        if (session.FindIssuanceStop() != expected)
        {
            return false;
        }

        session.SaveIssuanceStop(expected with { Restore = RestoreState.RecordsRead });
        return true;
    }

    /// <summary>Looks for the requests whose answer never came back.</summary>
    private async Task FindResultsAsync(IAuthorityReader authority, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var lost = (await ListInProgressAsync(cancellationToken).ConfigureAwait(false))
            .Where(e => e.Enrollment.State == EnrollmentState.Unknown
                || (e.Enrollment.State == EnrollmentState.Submitting && now >= e.Enrollment.StartedAt + LongestCall))
            .ToList();
        if (lost.Count == 0)
        {
            return;
        }

        // The gateway wrote the identifier of the enrollment in each request, which allows finding it here.
        var requests = (await authority.ListRequestsAsync(lost.Min(e => e.Enrollment.StartedAt), cancellationToken)
            .ConfigureAwait(false)).ToLookup(r => r.CorrelationId);
        foreach (var (enrollment, _) in lost)
        {
            if (requests[enrollment.Id].FirstOrDefault() is not { } found)
            {
                if (now >= enrollment.StartedAt + LongestCall)
                {
                    await enrollments.AbandonAsync(enrollment.Id, cancellationToken).ConfigureAwait(false);
                }

                continue;
            }

            // The gateway takes the certificate when the device asks again. See below if the device does not come back.
            var outcome = found.State is AuthorityRecordState.Issued or AuthorityRecordState.Pending
                ? new AuthorityOutcome.Pending(found.Request)
                : await authority.ReadAsync(found.Request, cancellationToken).ConfigureAwait(false);
            await enrollments.CompleteAsync(enrollment.Id, outcome, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Asks for the result of the requests that no device will come back for, so that a certificate never stays
    /// unknown.
    /// </summary>
    private async Task FollowPendingAsync(IAuthorityReader authority, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        foreach (var (enrollment, blocked) in await ListInProgressAsync(cancellationToken).ConfigureAwait(false))
        {
            if (enrollment is { State: EnrollmentState.Pending, AuthorityRequest: { } request }
                && (blocked || now >= enrollment.StartedAt + LongestAbsence))
            {
                var outcome = await authority.ReadAsync(request, cancellationToken).ConfigureAwait(false);
                await enrollments.CompleteAsync(enrollment.Id, outcome, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Lists the enrollments without a result, and whether their device is still authorized.</summary>
    private Task<List<(EnrollmentRecord Enrollment, bool Blocked)>> ListInProgressAsync(
        CancellationToken cancellationToken) => store.ChangeAsync(
            s => s.ListEnrollmentsInProgress()
                .Select(e => (e, s.FindDevice(e.DeviceId) is not { State: DeviceState.Authorized })).ToList(),
            cancellationToken);

    /// <summary>Looks for certificates that are missing from the inventory.</summary>
    private async Task CompareAsync(
        IAuthorityReader authority, DateTimeOffset? since, CancellationToken cancellationToken)
    {
        // Read before the inventory: a certificate issued in the meantime is not in this list.
        var issued = await authority.ListCertificatesAsync(since, cancellationToken).ConfigureAwait(false);
        var found = await store.ChangeAsync(session => Compare(session, issued), cancellationToken)
            .ConfigureAwait(false);
        foreach (var certificate in found.Where(c => c.Kind == UnknownCertificateKind.NotApproved))
        {
            LogNotApproved(certificate.SerialNumber, certificate.Request, certificate.Requester);
        }

        var elsewhere = found.Count(c => c.Kind == UnknownCertificateKind.IssuedElsewhere);
        if (elsewhere > 0)
        {
            LogIssuedElsewhere(elsewhere);
        }
    }

    /// <summary>
    /// Compares the certificates of the authority with the inventory, and records those that are missing.
    /// </summary>
    private List<UnknownCertificate> Compare(StorageSession session, IReadOnlyList<AuthorityRecord> issued)
    {
        var now = clock.GetUtcNow();
        var known = session.ListSerialNumbers().Select(Normalize).ToHashSet();
        var reported = session.ListUnknownCertificates(now).ToDictionary(c => c.SerialNumber);

        // AD CS gives sometimes the name of a template and sometimes its number. The number is learned from the
        // certificates that the inventory knows.
        _templates.UnionWith(session.ListAuthorityProfiles());
        _templates.UnionWith(issued.Where(r => r.Template is not null && known.Contains(Normalize(r.SerialNumber!)))
            .Select(r => r.Template!));

        var found = new List<UnknownCertificate>();
        foreach (var record in issued)
        {
            var serial = Normalize(record.SerialNumber!);

            // Reported once. It leaves the list when it is revoked or expires.
            if (reported.TryGetValue(serial, out var previous))
            {
                if (record.State == AuthorityRecordState.Revoked)
                {
                    session.Save(previous with { Revoked = true });
                }
            }
            else if (record.State == AuthorityRecordState.Issued && !known.Contains(serial)
                && Classify(session, record) is { } kind)
            {
                var certificate = new UnknownCertificate(
                    serial, kind, record.Request.Value, record.Requester, record.NotAfter ?? DateTimeOffset.MaxValue,
                    now)
                {
                    CommonName = record.CommonName,
                };
                session.Save(certificate);
                found.Add(certificate);
                if (kind == UnknownCertificateKind.NotApproved)
                {
                    session.Record(new(
                        now, new(AuditAuthorKind.Service), AuditAction.UnknownCertificateFound, AuditResult.Success)
                    {
                        SerialNumber = serial,
                        Detail = $"request {record.Request.Value} of {record.Requester}, for {record.CommonName}",
                    });
                }
            }
        }

        return found;
    }

    /// <summary>Tells why AegisEST should know a certificate, or <see langword="null"/> if it is not concerned.</summary>
    private UnknownCertificateKind? Classify(StorageSession session, AuthorityRecord record)
    {
        if (record.CorrelationId is { } id && session.FindEnrollment(id) is { InProgress: true })
        {
            // Its result is on its way.
            return null;
        }

        return record.CorrelationId is not null
            || string.Equals(record.Requester, options.Channel.PeerAccount, StringComparison.OrdinalIgnoreCase)
                ? UnknownCertificateKind.NotApproved
            : record.Template is not null && _templates.Contains(record.Template)
                ? UnknownCertificateKind.IssuedElsewhere
            : null;
    }

    [LoggerMessage(EventId = 121, Level = LogLevel.Error, Message = "The records of the authority cannot be compared")]
    private partial void LogFailure(Exception exception);

    [LoggerMessage(EventId = 122, Level = LogLevel.Error,
        Message = "AegisEST did not approve the certificate {Serial}, from request {Request} of {Requester}")]
    private partial void LogNotApproved(string serial, string request, string requester);

    [LoggerMessage(EventId = 123, Level = LogLevel.Warning,
        Message = "{Count} certificates were issued with a template of AegisEST on the request of other accounts")]
    private partial void LogIssuedElsewhere(int count);

    [LoggerMessage(EventId = 124, Level = LogLevel.Warning,
        Message = "The database was restored: nothing is issued until the records of the authority are read and an "
            + "administrator resumes the issuance")]
    private partial void LogRestored();

    [LoggerMessage(EventId = 125, Level = LogLevel.Information,
        Message = "The records of the authority were read after the restore. An administrator can resume the issuance")]
    private partial void LogReadAfterRestore();
}

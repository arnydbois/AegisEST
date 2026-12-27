//===============================================================================================================
// Name        : RevocationRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Revokes the certificates of the banned devices.
// Description : Asks the authority, tries again as long as it fails, then waits until the certificate is seen in
//               a CRL.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>
/// Revokes the certificates that the inventory marks as to be revoked, then watches for them in the CRL. The database
/// holds all the work to do, so that a stop or a failure loses nothing.
/// </summary>
/// <param name="store">Database.</param>
/// <param name="lists">Verified CRLs.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
/// <param name="revoker">Authority, or <see langword="null"/> if none is configured.</param>
internal sealed partial class RevocationRun(
    SqliteStore store, RevocationLists lists, TimeProvider clock, ILogger<RevocationRun> logger,
    ICertificateRevoker? revoker = null)
    : BackgroundService
{
    // Time between two searches in the database, and longest time between two attempts for one certificate.
    private static readonly TimeSpan Period = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan LongestDelay = TimeSpan.FromHours(1);

    /// <summary>Does everything that can be done now.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        var waiting = await store.ChangeAsync(
            s => s.ListUnfinishedRevocations(clock.GetUtcNow()), cancellationToken).ConfigureAwait(false);
        foreach (var certificate in waiting)
        {
            if (certificate.State == CertificateState.Revoked)
            {
                await LookInCrlAsync(certificate, cancellationToken).ConfigureAwait(false);
            }
            else if (revoker is not null && IsDue(certificate))
            {
                await RevokeAsync(revoker, certificate, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (revoker is null)
        {
            LogNoAuthority();
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Whatever fails here, the work stays in the database and is tried again.
            catch (Exception e)
#pragma warning restore CA1031
            {
                LogRunFailure(e);
            }

            await Task.Delay(Period, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>Tells whether to try again to revoke a certificate.</summary>
    private bool IsDue(CertificateRecord certificate)
    {
        // 1, 2, 4 minutes and so on, up to an hour. Never abandoned.
        var delay = TimeSpan.FromMinutes(1 << Math.Clamp(certificate.RevocationAttempts - 1, 0, 6));
        return certificate.RevocationAttemptedAt is not { } last
            || clock.GetUtcNow() >= last + (delay < LongestDelay ? delay : LongestDelay);
    }

    /// <summary>Asks the authority to revoke a certificate, and records the result whatever it is.</summary>
    private async Task RevokeAsync(
        ICertificateRevoker authority, CertificateRecord certificate, CancellationToken cancellationToken)
    {
        string? error;
        try
        {
            error = await authority.RevokeAsync(certificate.Der, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // One certificate must not block the others.
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            error = e.Message;
        }

        // Not cancelled: the authority has answered.
        var now = clock.GetUtcNow();
        await UpdateAsync(
            certificate,
            c => c with
            {
                State = error is null ? CertificateState.Revoked : c.State,
                RevokedAt = error is null ? now : null,
                RevocationAttempts = c.RevocationAttempts + 1,
                RevocationAttemptedAt = now,
                RevocationError = error,
            },
            new(now, new(AuditAuthorKind.Service), AuditAction.CertificateRevoked,
                error is null ? AuditResult.Success : AuditResult.Failed)
            { Detail = error },
            CancellationToken.None).ConfigureAwait(false);
        if (error is null)
        {
            LogRevoked(certificate.Thumbprint);
        }
        else
        {
            LogRevocationFailure(certificate.Thumbprint, error);
        }
    }

    /// <summary>Looks for a revoked certificate in the CRL: only then do the other systems refuse it.</summary>
    private async Task LookInCrlAsync(CertificateRecord certificate, CancellationToken cancellationToken)
    {
        using var parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
        if (lists.Check(parsed) == RevocationAnswer.Revoked)
        {
            var now = clock.GetUtcNow();
            await UpdateAsync(
                certificate,
                c => c with { PublishedAt = now },
                new(now, new(AuditAuthorKind.Service), AuditAction.RevocationPublished, AuditResult.Success),
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Changes a certificate and writes the event, in one transaction.</summary>
    private Task<bool> UpdateAsync(
        CertificateRecord certificate, Func<CertificateRecord, CertificateRecord> change, AuditEntry entry,
        CancellationToken cancellationToken) => store.ChangeAsync(
            session =>
            {
                // Read again: it may have changed during the call.
                session.Save(change(session.FindCertificate(certificate.Thumbprint)!));
                using var parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
                session.Record(entry with
                {
                    Device = session.FindDevice(certificate.DeviceId)!.Name,
                    Profile = certificate.Profile,
                    SerialNumber = parsed.SerialNumber,
                });
                return true;
            },
            cancellationToken);

    [LoggerMessage(EventId = 111, Level = LogLevel.Warning,
        Message = "No authority is configured: certificates cannot be revoked")]
    private partial void LogNoAuthority();

    [LoggerMessage(EventId = 112, Level = LogLevel.Information,
        Message = "The authority has revoked the certificate {Thumbprint}")]
    private partial void LogRevoked(string thumbprint);

    [LoggerMessage(EventId = 113, Level = LogLevel.Error,
        Message = "The certificate {Thumbprint} is not revoked yet: {Error}")]
    private partial void LogRevocationFailure(string thumbprint, string error);

    [LoggerMessage(EventId = 114, Level = LogLevel.Error, Message = "The pending revocations cannot be processed")]
    private partial void LogRunFailure(Exception exception);
}

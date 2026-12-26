using AegisEST.CA;
using AegisEST.Revocation;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisEST.CrlPublisher;

/// <summary>
/// Asks for a new CRL when the last one lacks a revoked certificate. The authority itself is the only source: nothing
/// is received from AegisEST, and a revocation made in the console of the authority is published as well.
/// </summary>
/// <param name="authority">Authority.</param>
/// <param name="clock">Clock.</param>
/// <param name="logger">Log.</param>
internal sealed partial class CrlPublication(ICrlPublisher authority, TimeProvider clock, ILogger<CrlPublication> logger)
    : BackgroundService
{
    // Also groups the revocations that follow each other.
    private static readonly TimeSpan Period = TimeSpan.FromSeconds(30);

    // Some certificates never appear in the CRL that is read here, such as those signed with a former key.
    private readonly HashSet<string> _requested = [];

    /// <summary>Compares the last CRL with the records of the authority, and publishes if needed.</summary>
    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        var crl = CertificateRevocationList.Read(
            await authority.ReadCrlAsync(cancellationToken).ConfigureAwait(false));
        var revoked = await authority.ListRevokedAsync(crl.ThisUpdate, cancellationToken).ConfigureAwait(false);
        _requested.IntersectWith(revoked);
        var missing = revoked.Where(s => !_requested.Contains(s) && !crl.Contains(Convert.FromHexString(s))).ToList();
        if (missing.Count == 0)
        {
            return;
        }

        await authority.PublishAsync(cancellationToken).ConfigureAwait(false);
        _requested.UnionWith(missing);
        LogPublished(missing.Count);
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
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
#pragma warning disable CA1031 // Whatever fails here is tried again.
            catch (Exception e)
#pragma warning restore CA1031
            {
                LogFailure(e);
            }

            await Task.Delay(Period, clock, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    [LoggerMessage(EventId = 401, Level = LogLevel.Information,
        Message = "CRL published, with {Count} newly revoked certificates")]
    private partial void LogPublished(int count);

    [LoggerMessage(EventId = 402, Level = LogLevel.Error, Message = "The CRL cannot be checked or published")]
    private partial void LogFailure(Exception exception);
}

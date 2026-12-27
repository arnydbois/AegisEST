//===============================================================================================================
// Name        : LinkOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Links unknown certificates to devices.
// Description : The certificate itself always comes from the authority: the caller only gives its serial number.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging;

namespace AegisEST.API;

/// <summary>Part of the operations that links a certificate issued without AegisEST to a device.</summary>
internal sealed partial class Operations
{
    /// <summary>Links an unknown certificate to a device, so that a ban revokes it too.</summary>
    private async Task<Results<Ok<DeviceView>, ProblemHttpResult>> LinkCertificateAsync(
        string name, CertificateLinkRequest request, HttpContext context, CancellationToken cancellationToken)
    {
        // Checked before the authority is asked, which may take time. It must not happen inside a transaction.
        var (exists, unknown) = await store.ChangeAsync(
            s => (s.FindDevice(name) is not null, FindUnknown(s, request.SerialNumber)), cancellationToken)
            .ConfigureAwait(false);
        if (!exists)
        {
            return Problems.UnknownDevice;
        }

        if (unknown is null)
        {
            return Problems.UnknownCertificate;
        }

        var outcome = await ReadCertificateAsync(unknown, cancellationToken).ConfigureAwait(false);
        if (outcome is AuthorityOutcome.Unavailable)
        {
            return Problems.AuthorityUnavailable;
        }

        // An authority that was restored may give the same number to another request, so the certificate is compared.
        if (outcome is not AuthorityOutcome.Issued { Certificate: var der } || !IsSame(unknown, der))
        {
            return Problems.UnknownCertificate;
        }

        return await store.ChangeAsync<Results<Ok<DeviceView>, ProblemHttpResult>>(
            s =>
            {
                // Someone else may have acted while the authority was answering.
                if (s.FindDevice(name) is not { } device)
                {
                    return Problems.UnknownDevice;
                }

                if (FindUnknown(s, request.SerialNumber) is not { } found)
                {
                    return Problems.UnknownCertificate;
                }

                if (!DeviceLifecycle.Link(
                    s, device.Id, der, $"Request {found.Request} of {found.Requester}", Author(context),
                    clock.GetUtcNow()))
                {
                    return Problems.CertificateInUse;
                }

                s.Remove(found);
                return TypedResults.Ok(Show(s, device));
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Finds a certificate in the list of the unknown ones.</summary>
    private UnknownCertificate? FindUnknown(StorageSession session, string serialNumber) =>
        session.ListUnknownCertificates(clock.GetUtcNow()).FirstOrDefault(c => c.HasSerialNumber(serialNumber));

    /// <summary>Asks the authority for a certificate. Any failure means that it is not available for now.</summary>
    private async Task<AuthorityOutcome> ReadCertificateAsync(
        UnknownCertificate certificate, CancellationToken cancellationToken)
    {
        try
        {
            return records is null
                ? new AuthorityOutcome.Unavailable(false)
                : await records.ReadAsync(new(certificate.Request), cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Whatever fails here, nothing has changed and the operator can try again.
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(e, certificate.Request);
            return new AuthorityOutcome.Unavailable(false);
        }
    }

    /// <summary>Tells whether the certificate given by the authority is the one in the list.</summary>
    private static bool IsSame(UnknownCertificate unknown, byte[] der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return unknown.HasSerialNumber(certificate.SerialNumber);
    }

    [LoggerMessage(EventId = 142, Level = LogLevel.Warning,
        Message = "The authority did not give the certificate of the request {Request}")]
    private partial void LogUnreadable(Exception exception, string request);
}

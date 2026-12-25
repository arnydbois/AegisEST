namespace AegisEST.CA;

/// <summary>Revokes certificates. Loaded by the control process, with the revocation identity.</summary>
public interface ICertificateRevoker
{
    /// <summary>Revokes a certificate for good. Revoking it again succeeds.</summary>
    /// <param name="certificate">Certificate, DER encoded.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>
    /// The reason of the failure, for operators only, or <see langword="null"/> once the authority has confirmed. The
    /// certificate only appears in the next CRL.
    /// </returns>
    Task<string?> RevokeAsync(byte[] certificate, CancellationToken cancellationToken);
}

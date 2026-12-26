namespace AegisEST.CA;

/// <summary>
/// Publishes CRLs. Loaded by the publisher only, with the publication identity. Every failure is an exception.
/// </summary>
public interface ICrlPublisher
{
    /// <summary>Reads the last CRL that the authority has signed, DER encoded.</summary>
    Task<byte[]> ReadCrlAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Lists the serial numbers, in hexadecimal, of the unexpired certificates revoked since a date. The list may start
    /// earlier.
    /// </summary>
    Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken cancellationToken);

    /// <summary>Asks the authority to sign and publish a complete CRL now.</summary>
    Task PublishAsync(CancellationToken cancellationToken);
}

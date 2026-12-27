//===============================================================================================================
// Name        : ICrlPublisher.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Publication of the CRL by an authority.
// Description : Interface used by the publisher, which runs on the server of the authority with an account of
//               its own.
//===============================================================================================================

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

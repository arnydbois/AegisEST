//===============================================================================================================
// Name        : CrlReader.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Fetches a CRL.
// Description : Over HTTP or HTTPS, or in a file, with a limit on its size and on the time.
//===============================================================================================================

namespace AegisEST.Revocation;

/// <summary>Reads CRLs where the authorities publish them: over HTTP or in a file.</summary>
/// <remarks>Plain HTTP is enough, because a CRL is signed.</remarks>
public sealed class CrlReader : IDisposable
{
    /// <summary>Largest CRL accepted, in bytes: several hundred thousand entries.</summary>
    public const int MaximumSize = 32 * 1024 * 1024;

    private readonly HttpClient _client = new(new SocketsHttpHandler
    {
        // Only the configured addresses are contacted.
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
    })
    {
        Timeout = TimeSpan.FromSeconds(30),
        MaxResponseContentBufferSize = MaximumSize,
    };

    /// <summary>Tells whether an address is supported: HTTP, HTTPS or the absolute path of a file.</summary>
    public static bool IsSupported(string address) => IsWeb(address) || Path.IsPathFullyQualified(address);

    /// <summary>Reads a CRL.</summary>
    /// <exception cref="IOException">The file cannot be read, or is too large.</exception>
    /// <exception cref="UnauthorizedAccessException">The file cannot be read.</exception>
    /// <exception cref="HttpRequestException">The server did not answer with a CRL, or it is too large.</exception>
    /// <exception cref="OperationCanceledException">The server took too long, or the program stops.</exception>
    public async Task<byte[]> ReadAsync(string address, CancellationToken cancellationToken)
    {
        if (IsWeb(address))
        {
            return await _client.GetByteArrayAsync(new Uri(address), cancellationToken).ConfigureAwait(false);
        }

        // The size is checked first, so that a wrong path does not load a huge file.
        return new FileInfo(address).Length > MaximumSize
            ? throw new IOException("The file is too large.")
            : await File.ReadAllBytesAsync(address, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public void Dispose() => _client.Dispose();

    /// <summary>Tells an address of a server from the path of a file.</summary>
    private static bool IsWeb(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);
}

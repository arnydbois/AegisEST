using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace AegisEST.Gateway;

/// <summary>Sets up the HTTPS listener exposed to devices.</summary>
public static class EstListener
{
    /// <summary>Largest request body accepted, in bytes. A P-384 or RSA 4096 request needs far less.</summary>
    public const int MaximumBodySize = 32 * 1024;

    /// <summary>Adds the listener. There is no plain HTTP listener.</summary>
    /// <param name="kestrel">Server options.</param>
    /// <param name="endpoint">Address and port.</param>
    /// <param name="certificate">Certificate of the server, with its private key.</param>
    /// <param name="intermediates">Intermediate certificates to send with it.</param>
    public static void ListenEst(
        this KestrelServerOptions kestrel,
        IPEndPoint endpoint,
        X509Certificate2 certificate,
        X509Certificate2Collection intermediates)
    {
        ArgumentNullException.ThrowIfNull(kestrel);
        kestrel.AddServerHeader = false;
        var limits = kestrel.Limits;
        limits.MaxRequestBodySize = MaximumBodySize;
        limits.MaxRequestHeadersTotalSize = 16 * 1024;
        limits.RequestHeadersTimeout = TimeSpan.FromSeconds(15);
        limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
        limits.MaxConcurrentConnections = 500;
        kestrel.Listen(endpoint, listener =>
        {
            listener.Protocols = HttpProtocols.Http1;
            listener.UseHttps(https =>
            {
                https.ServerCertificate = certificate;
                https.ServerCertificateChain = intermediates;
                https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                https.HandshakeTimeout = TimeSpan.FromSeconds(15);
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;

                // DANGER: any certificate passes the handshake, which only proves possession of its key. It is never
                // an identity until the control process has checked it. Refusing it here would close the connection
                // without a reason, and would block a device that has an expired certificate and a valid code.
                https.ClientCertificateValidation = (_, _, _) => true;
            });
        });
    }
}

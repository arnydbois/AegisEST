//===============================================================================================================
// Name        : EstListener.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Opens the HTTPS port of the devices.
// Description : TLS 1.2 and 1.3, optional client certificate, and limits on sizes, times and connections. There
//               is no plain HTTP.
//===============================================================================================================

using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace AegisEST.Gateway;

/// <summary>Sets up the HTTPS listener exposed to devices.</summary>
public static class EstListener
{
    /// <summary>Largest request body accepted, in bytes. A P-384 or RSA 4096 request needs far less.</summary>
    public const int MaximumBodySize = 32 * 1024;

    /// <summary>
    /// Most connections of one address: enough for many devices behind the same router, and far less than the total.
    /// </summary>
    private const int MostConnectionsPerAddress = 50;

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

        // These limits apply before any identity is known: a client that sends slowly or opens many connections cannot
        // stop the others.
        limits.MaxRequestBodySize = MaximumBodySize;
        limits.MaxRequestHeadersTotalSize = 16 * 1024;
        limits.RequestHeadersTimeout = TimeSpan.FromSeconds(15);
        limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
        limits.MaxConcurrentConnections = 500;
        var connections = new ConnectionsPerAddress(MostConnectionsPerAddress);
        kestrel.Listen(endpoint, listener =>
        {
            // Before the handshake: the clients above the limit cost nothing more.
            listener.Use(next => connection =>
                connections.RunAsync(((IPEndPoint)connection.RemoteEndPoint!).Address, () => next(connection)));

            // The channel binding belongs to one connection, and HTTP/2 would mix several requests on it.
            listener.Protocols = HttpProtocols.Http1;
            listener.UseHttps(https =>
            {
                // TLS 1.2 stays available: some devices have nothing else, and tls-unique only exists there.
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

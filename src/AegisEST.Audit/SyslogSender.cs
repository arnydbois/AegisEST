//===============================================================================================================
// Name        : SyslogSender.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Sends events to a syslog server over TLS.
// Description : Follows RFC 5425 and RFC 9662. Syslog has no acknowledgement, so the end of the connection is
//               used to know whether the server received everything.
//===============================================================================================================

using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.Audit;

/// <summary>Last event that a syslog server received.</summary>
/// <param name="Server">Address of the server.</param>
/// <param name="Sequence">Number of the event.</param>
/// <param name="Hash">Hash of the event.</param>
/// <param name="At">Date on which it was sent.</param>
public sealed record SentPosition(string Server, long Sequence, string Hash, DateTimeOffset At);

/// <summary>Sends events to a syslog server over TLS (RFC 5425, RFC 9662).</summary>
/// <param name="host">Name or address of the server, which its certificate must contain.</param>
/// <param name="port">Port.</param>
public sealed class SyslogSender(string host, int port)
{
    /// <summary>Time left to the server to refuse the client.</summary>
    private static readonly TimeSpan RefusalDelay = TimeSpan.FromSeconds(1);

    private readonly string _computer = GetComputerName();

    /// <summary>Port reserved for syslog over TLS.</summary>
    public const int DefaultPort = 6514;

    /// <summary>Address of the server.</summary>
    public string Server { get; } = string.Create(CultureInfo.InvariantCulture, $"{host}:{port}");

    /// <summary>
    /// Recognizes the only certificate to accept, instead of checking its name and its authority.
    /// </summary>
    public Func<X509Certificate, bool>? IsExpected { get; init; }

    /// <summary>Accepts only the certificates of these authorities, instead of those that the system trusts.</summary>
    public X509Certificate2Collection? Authorities { get; init; }

    /// <summary>Certificate that proves the identity of AegisEST, with its intermediates.</summary>
    public (X509Certificate2 Certificate, X509Certificate2Collection Intermediates)? Identity { get; init; }

    /// <summary>Longest time to send one group of events.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Sends events. An exception means that the server may not have received all of them.</summary>
    /// <exception cref="TimeoutException">The server did not confirm in time.</exception>
    public async Task SendAsync(IEnumerable<AuditEvent> events, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(events);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Timeout);
        try
        {
            await SendWithinLimitAsync(events, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"{Server} did not receive the events in time.", e);
        }
    }

    /// <summary>Connects, sends the events, then makes sure that the server received them.</summary>
    private async Task SendWithinLimitAsync(IEnumerable<AuditEvent> events, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        var tls = new SslStream(client.GetStream());
        await using (tls.ConfigureAwait(false))
        {
            await tls.AuthenticateAsClientAsync(CreateOptions(), cancellationToken).ConfigureAwait(false);
            foreach (var audit in events)
            {
                await tls.WriteAsync(SyslogMessage.Frame(audit, _computer), cancellationToken).ConfigureAwait(false);
            }

            // Syslog has no acknowledgement. A server that refuses the client closes the connection by itself, sometimes
            // after it read everything: in TLS 1.3, the handshake ends before the server checks the client.
            var end = ReadToEndAsync(tls, cancellationToken);
            await Task.WhenAny(end, Task.Delay(RefusalDelay, cancellationToken)).ConfigureAwait(false);
            if (end.IsCompleted)
            {
                await end.ConfigureAwait(false);
                throw new IOException($"{Server} closed the connection by itself, so it may not have received the events.");
            }

            // Otherwise, it waits for the end of the connection, which it only sees after everything that comes before.
            // So it received the events once it closes too. Some servers do it without the closing message of TLS.
            await tls.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
            client.Client.Shutdown(SocketShutdown.Send);
            await end.ConfigureAwait(false);
        }
    }

    /// <summary>Waits until the server closes the connection.</summary>
    private static async Task ReadToEndAsync(SslStream tls, CancellationToken cancellationToken)
    {
        var ignored = new byte[256];
        while (await tls.ReadAsync(ignored, cancellationToken).ConfigureAwait(false) > 0)
        {
            // A syslog server has nothing to say.
        }
    }

    /// <summary>
    /// Decides how the server is recognized: by its fingerprint, by chosen authorities, or as the system does.
    /// </summary>
    private SslClientAuthenticationOptions CreateOptions()
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ClientCertificateContext = Identity is { } identity
                ? SslStreamCertificateContext.Create(identity.Certificate, identity.Intermediates, offline: true)
                : null,
        };
        if (IsExpected is { } isExpected)
        {
            options.RemoteCertificateValidationCallback =
                (_, certificate, _, _) => certificate is not null && isExpected(certificate);
        }
        else if (Authorities is { } authorities)
        {
            // The authorities of the system do not count any more. An internal log server rarely has a CRL that this
            // computer can reach, so none is required.
            options.CertificateChainPolicy = new()
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
            };
            options.CertificateChainPolicy.CustomTrustStore.AddRange(authorities);
            options.CertificateChainPolicy.ExtraStore.AddRange(authorities);
        }

        return options;
    }

    /// <summary>Gives the full name of this computer, which the messages contain.</summary>
    private static string GetComputerName()
    {
        var properties = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
        return properties.DomainName is { Length: > 0 } domain && domain != "(none)"
            && !properties.HostName.Contains('.', StringComparison.Ordinal)
                ? $"{properties.HostName}.{domain}"
                : properties.HostName;
    }
}

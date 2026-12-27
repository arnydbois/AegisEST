//===============================================================================================================
// Name        : SyslogServer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Syslog server for the tests.
// Description : Receives messages over TLS, and can refuse, stop in the middle or close badly.
//===============================================================================================================

using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace AegisEST.Tests.Integration;

/// <summary>Syslog server that follows RFC 5425, or fails in a chosen way.</summary>
internal sealed class SyslogServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly X509Certificate2 _certificate;
    private readonly Task _running;

    public SyslogServer(X509Certificate2 certificate)
    {
        _certificate = certificate;
        _listener.Start();
        _running = RunAsync();
    }

    /// <summary>Port, chosen by the system.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>Contents of the messages.</summary>
    public ConcurrentQueue<JsonElement> Received { get; } = [];

    /// <summary>Numbers of the events received, in the order of their arrival.</summary>
    public IEnumerable<long> Numbers => Received.Select(r => r.GetProperty("sequence").GetInt64());

    /// <summary>Clients seen, by the thumbprint of their certificate.</summary>
    public ConcurrentQueue<string?> Clients { get; } = [];

    /// <summary>Stops in the middle, after this number of messages, without closing properly.</summary>
    public int? BreakAfter { get; set; }

    /// <summary>Never confirms that the connection is closed.</summary>
    public bool Silent { get; set; }

    /// <summary>Closes the connection without the closing message of TLS.</summary>
    public bool Abrupt { get; set; }

    /// <summary>Time before the certificate of the client is checked.</summary>
    public TimeSpan CheckDelay { get; set; }

    /// <summary>Refuses a client without certificate.</summary>
    public bool CertificateRequired { get; set; }

    public SslProtocols Protocols { get; set; } = SslProtocols.Tls12 | SslProtocols.Tls13;

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _running;
        _stop.Dispose();
    }

    /// <summary>Accepts one connection after the other, until the end of the test.</summary>
    private async Task RunAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                await ServeAsync(client);
            }
            catch (Exception e) when (e is IOException or AuthenticationException or OperationCanceledException or SocketException)
            {
                // The next connection may be better.
            }
        }
    }

    /// <summary>Receives the messages of a connection, then closes it in the chosen way.</summary>
    private async Task ServeAsync(TcpClient client)
    {
        await using var tls = new SslStream(client.GetStream());
        await tls.AuthenticateAsServerAsync(
            new()
            {
                ServerCertificate = _certificate,
                EnabledSslProtocols = Protocols,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = (_, c, _, _) =>
                {
                    Thread.Sleep(CheckDelay);
                    return c is not null || !CertificateRequired;
                },
            },
            _stop.Token);
        Clients.Enqueue((tls.RemoteCertificate as X509Certificate2)?.Thumbprint);
        for (var count = 0; ; count++)
        {
            if (count == BreakAfter)
            {
                // Without waiting: the client sees a cut connection (TCP reset), as after a crash.
                client.Client.LingerState = new(true, 0);
                client.Client.Close();
                return;
            }

            if (await ReadAsync(tls) is not { } message)
            {
                break;
            }

            Received.Enqueue(JsonDocument.Parse(message[message.IndexOf('{', StringComparison.Ordinal)..]).RootElement);
        }

        if (Silent)
        {
            await Task.Delay(System.Threading.Timeout.Infinite, _stop.Token);
        }

        if (!Abrupt)
        {
            await tls.ShutdownAsync();
        }
    }

    /// <summary>Reads a message: its length in digits, a space, then its content (RFC 5425, section 4.3).</summary>
    private async Task<string?> ReadAsync(SslStream tls)
    {
        var (length, digit) = (0, new byte[1]);
        while (await tls.ReadAsync(digit, _stop.Token) == 1)
        {
            if (digit[0] == ' ')
            {
                var message = new byte[length];
                await tls.ReadExactlyAsync(message, _stop.Token);
                return Encoding.UTF8.GetString(message);
            }

            length = (length * 10) + digit[0] - '0';
        }

        return null;
    }
}

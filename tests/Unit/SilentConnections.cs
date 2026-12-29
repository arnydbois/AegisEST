//===============================================================================================================
// Name        : SilentConnections.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Client that opens connections and sends nothing.
// Description : Checks that one address cannot take the connections of the others. Shared by several test projects.
// Usage       : SilentConnections.Check(address, 50, source => ...)
//===============================================================================================================

using System.Net;
using System.Net.Sockets;

namespace AegisEST.Tests.Unit;

/// <summary>Opens connections and sends nothing, as someone who wants to block a server would.</summary>
internal static class SilentConnections
{
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(10);

    /// <summary>Checks the limit, that another address is still served, and that the limit ends.</summary>
    /// <param name="server">Address of the server.</param>
    /// <param name="limit">Expected limit.</param>
    /// <param name="isServed">Sends a request from an address, and tells whether it was answered.</param>
    public static async Task Check(Uri server, int limit, Func<IPAddress, Task<bool>> isServed)
    {
        const int tooMany = 5;
        var other = IPAddress.Parse("127.0.0.2");
        var sockets = new List<Socket>();
        try
        {
            for (var i = 0; i < limit + tooMany; i++)
            {
                sockets.Add(await Open(IPAddress.Loopback, server.Port));
            }

            // The server closes those above the limit. The others stay open: they are not blamed yet.
            await Until(() => Task.FromResult(sockets.Count(IsClosed) == tooMany));
            await Assert.ThrowsAsync<HttpRequestException>(() => isServed(IPAddress.Loopback));
            Assert.True(await isServed(other));
        }
        finally
        {
            sockets.ForEach(s => s.Dispose());
        }

        await Until(async () =>
        {
            try
            {
                return await isServed(IPAddress.Loopback);
            }
            catch (HttpRequestException)
            {
                return false;
            }
        });
    }

    /// <summary>Connects from a chosen address of this computer, for a client of HTTP.</summary>
    public static async ValueTask<Stream> Connect(IPAddress source, int port) =>
        new NetworkStream(await Open(source, port), ownsSocket: true);

    private static async Task<Socket> Open(IPAddress source, int port)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(source, 0));
        await socket.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken);
        return socket;
    }

    /// <summary>Tells whether the server closed a connection on which it never writes.</summary>
    private static bool IsClosed(Socket socket) => socket.Poll(0, SelectMode.SelectRead);

    private static async Task Until(Func<Task<bool>> condition)
    {
        var start = DateTime.UtcNow;
        while (!await condition())
        {
            Assert.True(DateTime.UtcNow < start + Longest, "The expected state never came.");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }
}

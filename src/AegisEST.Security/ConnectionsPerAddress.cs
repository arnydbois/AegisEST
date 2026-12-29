//===============================================================================================================
// Name        : ConnectionsPerAddress.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Limits the connections of one address.
// Description : Used by the two HTTPS ports before the TLS handshake, so that one computer cannot take all the
//               connections and prevent the others from being served.
//===============================================================================================================

using System.Net;

namespace AegisEST.Security;

/// <summary>Counts the open connections of each address.</summary>
/// <param name="limit">Most connections of one address at the same time.</param>
public sealed class ConnectionsPerAddress(int limit)
{
    private readonly Lock _lock = new();

    // Only the addresses that have a connection, so that the size never exceeds the number of connections.
    private readonly Dictionary<IPAddress, int> _open = [];

    /// <summary>Serves a connection, or returns at once if its address already has too many: it is then closed.</summary>
    /// <param name="address">Address of the client.</param>
    /// <param name="serve">Serves the connection until its end.</param>
    public async Task RunAsync(IPAddress address, Func<Task> serve)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(serve);
        lock (_lock)
        {
            var count = _open.GetValueOrDefault(address);
            if (count >= limit)
            {
                return;
            }

            _open[address] = count + 1;
        }

        try
        {
            await serve().ConfigureAwait(false);
        }
        finally
        {
            lock (_lock)
            {
                if (--_open[address] == 0)
                {
                    _open.Remove(address);
                }
            }
        }
    }
}

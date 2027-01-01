//===============================================================================================================
// Name        : LocalAddress.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : IPv4 address of this computer.
// Description : Proposed by the assistant of the domain. Empty when several addresses are possible: a wrong one in the
//               DNS would be harder to notice than an empty field.
//===============================================================================================================

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace AegisEST.Installation;

/// <summary>Finds the address that other computers use to reach this one.</summary>
public static class LocalAddress
{
    /// <summary>Gives the only possible IPv4 address, or an empty text.</summary>
    public static string Find()
    {
        try
        {
            return Choose(NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Select(n => n.GetIPProperties())
                .SelectMany(p => p.UnicastAddresses.Select(a => (a.Address, p.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any))))));
        }
        catch (NetworkInformationException)
        {
            return "";
        }
    }

    /// <summary>Chooses among the addresses of the network cards. Those of a card with a gateway come first.</summary>
    internal static string Choose(IEnumerable<(IPAddress Address, bool HasGateway)> addresses)
    {
        // Windows takes an address in 169.254.0.0/16 by itself when nobody gives it one.
        var possible = addresses
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address)
                && a.Address.GetAddressBytes() is not [169, 254, ..])
            .ToList();
        var best = possible.Exists(a => a.HasGateway) ? possible.FindAll(a => a.HasGateway) : possible;
        return best is [var only] ? only.Address.ToString() : "";
    }
}

//===============================================================================================================
// Name        : WindowsFirewall.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Rules of AegisEST in the Windows firewall.
// Description : One rule for each port, limited to the program that uses it and to the networks chosen.
//===============================================================================================================

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AegisEST.Installation;

/// <summary>Uses the COM objects of the firewall, which .NET does not cover.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsFirewall
{
    /// <summary>Creates a rule, in place of the one that has the same name.</summary>
    /// <param name="name">Name, which never changes.</param>
    /// <param name="program">Program that listens.</param>
    /// <param name="port">TCP port.</param>
    /// <param name="networks">Networks that may connect.</param>
    public static void Allow(string name, string program, int port, IReadOnlyList<string> networks)
    {
        // Constants of the Windows API.
        const int tcp = 6;
        const int inbound = 1;
        const int allow = 1;
        const int everyProfile = int.MaxValue;

        dynamic rule = Create("HNetCfg.FWRule");
        rule.Name = name;
        rule.Grouping = "AegisEST";
        rule.ApplicationName = program;
        rule.Protocol = tcp;
        rule.LocalPorts = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        rule.RemoteAddresses = string.Join(',', networks);
        rule.Direction = inbound;
        rule.Profiles = everyProfile;
        rule.Action = allow;
        rule.Enabled = true;

        dynamic rules = Create("HNetCfg.FwPolicy2").Rules;
        if (Networks(name) is not null)
        {
            rules.Remove(name);
        }

        rules.Add(rule);
    }

    /// <summary>Reads the networks of a rule, or gives <see langword="null"/> if it does not exist.</summary>
    public static string? Networks(string name)
    {
        try
        {
            string networks = Create("HNetCfg.FwPolicy2").Rules.Item(name).RemoteAddresses;
            return string.Join(", ", networks.Split(',').Select(ServerSettings.Shorten));
        }
        catch (Exception e) when (e is FileNotFoundException or COMException)
        {
            return null;
        }
    }

    private static dynamic Create(string name) => Activator.CreateInstance(Type.GetTypeFromProgID(name, throwOnError: true)!)!;
}

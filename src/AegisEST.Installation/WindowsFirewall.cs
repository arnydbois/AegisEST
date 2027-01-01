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
    // Constants of the Windows API.
    private const int Tcp = 6;
    private const int Inbound = 1;
    private const int AllowAction = 1;
    private const int EveryProfile = int.MaxValue;

    /// <summary>Creates a rule, in place of the one that has the same name.</summary>
    /// <param name="name">Name, which never changes.</param>
    /// <param name="program">Program that listens.</param>
    /// <param name="port">TCP port.</param>
    /// <param name="networks">Networks that may connect.</param>
    public static void Allow(string name, string program, int port, IReadOnlyList<string> networks)
    {
        dynamic rule = Create("HNetCfg.FWRule");
        rule.Name = name;
        rule.Grouping = "AegisEST";
        rule.ApplicationName = program;
        rule.Protocol = Tcp;
        rule.LocalPorts = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        rule.RemoteAddresses = string.Join(',', networks);
        rule.Direction = Inbound;
        rule.Profiles = EveryProfile;
        rule.Action = AllowAction;
        rule.Enabled = true;

        dynamic rules = Create("HNetCfg.FwPolicy2").Rules;
        if (Networks(name) is not null)
        {
            rules.Remove(name);
        }

        rules.Add(rule);
    }

    /// <summary>Whether the rule is already the one that <see cref="Allow"/> would create.</summary>
    public static bool IsAllowed(string name, string program, int port, string networks)
    {
        if (Networks(name) is not { } current)
        {
            return false;
        }

        dynamic rule = Create("HNetCfg.FwPolicy2").Rules.Item(name);
        return Rules.SameNetworks(current, networks)
            && string.Equals((string?)rule.ApplicationName, program, StringComparison.OrdinalIgnoreCase)
            && (string?)rule.LocalPorts == port.ToString(System.Globalization.CultureInfo.InvariantCulture)
            && (int)rule.Protocol == Tcp && (int)rule.Direction == Inbound && (int)rule.Action == AllowAction
            && (int)rule.Profiles == EveryProfile && (bool)rule.Enabled;
    }

    /// <summary>Reads the networks of a rule, or gives <see langword="null"/> if it does not exist.</summary>
    public static string? Networks(string name)
    {
        try
        {
            string networks = Create("HNetCfg.FwPolicy2").Rules.Item(name).RemoteAddresses;
            return string.Join(", ", networks.Split(',').Select(Rules.Shorten));
        }
        catch (Exception e) when (e is FileNotFoundException or COMException)
        {
            return null;
        }
    }

    private static dynamic Create(string name) => Activator.CreateInstance(Type.GetTypeFromProgID(name, throwOnError: true)!)!;
}

//===============================================================================================================
// Name        : ServerSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What an administrator enters to install the EST server.
// Description : Values of the assistant, with the rules that they must follow before anything is changed on the server.
//===============================================================================================================

using System.Net;
using System.Text.RegularExpressions;

namespace AegisEST.Installation;

/// <summary>A value that cannot be used.</summary>
/// <param name="Setting">Name of the property of <see cref="ServerSettings"/>, so that a window can point at it.</param>
/// <param name="Text">Key of the explanation, in the texts of the assistants.</param>
/// <param name="Value">Value or part of it that is wrong.</param>
public sealed record Problem(string Setting, string Text, string Value = "");

/// <summary>Settings of the <i>EST server</i> role.</summary>
public sealed partial record ServerSettings
{
    /// <summary>Folder of the configuration files, of the data and of the logs, unless others are chosen.</summary>
    public const string DefaultFolder = @"C:\ProgramData\AegisEST";

    /// <summary>gMSA of the control program, as <c>EXAMPLE\est-control$</c>.</summary>
    public string ControlAccount { get; init; } = "";

    /// <summary>gMSA of the gateway, as <c>EXAMPLE\est-gateway$</c>.</summary>
    public string GatewayAccount { get; init; } = "";

    /// <summary>AD CS authority, as <c>server\name of the authority</c>.</summary>
    public string Authority { get; init; } = "";

    /// <summary>Address and port of the devices.</summary>
    public string GatewayListen { get; init; } = "0.0.0.0:443";

    /// <summary>Thumbprint of the certificate shown to the devices. Empty if the configuration names files.</summary>
    public string GatewayCertificate { get; init; } = "";

    /// <summary>Networks of the devices, separated by commas. <c>*</c> is every address.</summary>
    public string GatewayNetworks { get; init; } = "";

    /// <summary>Address and port of the web interface.</summary>
    public string WebListen { get; init; } = "0.0.0.0:8444";

    /// <summary>Thumbprint of the certificate of the web interface. Empty if the configuration names files.</summary>
    public string WebCertificate { get; init; } = "";

    /// <summary>Networks of the administrators, separated by commas. <c>*</c> is every address.</summary>
    public string WebNetworks { get; init; } = "";

    /// <summary>Accounts or groups that read everything.</summary>
    public IReadOnlyList<string> Readers { get; init; } = [];

    /// <summary>Accounts or groups that manage the devices.</summary>
    public IReadOnlyList<string> Operators { get; init; } = [];

    /// <summary>Accounts or groups that manage the profiles and the settings.</summary>
    public IReadOnlyList<string> Administrators { get; init; } = [];

    /// <summary>Path of the database.</summary>
    public string Database { get; init; } = DefaultFolder + @"\data\aegisest.db";

    /// <summary>Folder of the technical log of the control program.</summary>
    public string ControlLogs { get; init; } = DefaultFolder + @"\logs\control";

    /// <summary>Folder of the technical log of the gateway.</summary>
    public string GatewayLogs { get; init; } = DefaultFolder + @"\logs\gateway";

    /// <summary>Folder of the database.</summary>
    public string DataFolder => Parent(Database);

    /// <summary>Checks the values alone, without the server or the domain.</summary>
    /// <param name="keepsFiles">Whether each certificate may stay in files, as the current configuration says.</param>
    public IReadOnlyList<Problem> Check((bool Gateway, bool Web) keepsFiles = default)
    {
        var problems = new List<Problem>();

        CheckAccount(nameof(ControlAccount), ControlAccount);
        CheckAccount(nameof(GatewayAccount), GatewayAccount);
        if (Same(ControlAccount, GatewayAccount))
        {
            // A gateway taken over from the network could otherwise revoke, and read the database.
            problems.Add(new(nameof(GatewayAccount), "SameAccount"));
        }

        if (Authority.Split('\\') is not [var server, var name] || Blank(server) || Blank(name))
        {
            problems.Add(new(nameof(Authority), "BadAuthority", Authority));
        }

        var devices = CheckListen(nameof(GatewayListen), GatewayListen);
        var web = CheckListen(nameof(WebListen), WebListen);
        if (devices is not null && web is not null && devices.Port == web.Port
            && (IsAny(devices) || IsAny(web) || devices.Address.Equals(web.Address)))
        {
            problems.Add(new(nameof(WebListen), "SamePort"));
        }

        CheckCertificate(nameof(GatewayCertificate), GatewayCertificate, keepsFiles.Gateway);
        CheckCertificate(nameof(WebCertificate), WebCertificate, keepsFiles.Web);
        CheckNetworks(nameof(GatewayNetworks), GatewayNetworks);
        CheckNetworks(nameof(WebNetworks), WebNetworks);

        CheckMembers(nameof(Readers), Readers);
        CheckMembers(nameof(Operators), Operators);
        CheckMembers(nameof(Administrators), Administrators);
        if (Administrators.Count == 0)
        {
            problems.Add(new(nameof(Administrators), "NoAdministrator"));
        }

        CheckFolders();
        return problems;

        void CheckAccount(string setting, string value)
        {
            if (!Gmsa().IsMatch(value))
            {
                problems.Add(new(setting, "BadGmsa", value));
            }
        }

        IPEndPoint? CheckListen(string setting, string value)
        {
            // Without its port, an address would be accepted with the port 0.
            if (IPEndPoint.TryParse(value, out var endpoint) && endpoint.Port != 0
                && value.EndsWith($":{endpoint.Port}", StringComparison.Ordinal))
            {
                return endpoint;
            }

            problems.Add(new(setting, "BadListen", value));
            return null;
        }

        void CheckCertificate(string setting, string value, bool keepsFile)
        {
            if (value.Length == 0 ? !keepsFile : !Thumbprint().IsMatch(value))
            {
                problems.Add(new(setting, "NoCertificate"));
            }
        }

        void CheckNetworks(string setting, string value)
        {
            var networks = SplitNetworks(value);
            if (networks.Count == 0)
            {
                problems.Add(new(setting, "NoNetwork"));
            }

            problems.AddRange(networks.Where(n => !IsNetwork(n)).Select(n => new Problem(setting, "BadNetwork", n)));
        }

        void CheckMembers(string setting, IReadOnlyList<string> members) =>
            problems.AddRange(members.Where(m => !Member().IsMatch(m)).Select(m => new Problem(setting, "BadMember", m)));

        void CheckFolders()
        {
            (string Setting, string Path)[] folders =
                [(nameof(Database), DataFolder), (nameof(ControlLogs), ControlLogs), (nameof(GatewayLogs), GatewayLogs)];
            for (var i = 0; i < folders.Length; i++)
            {
                var (setting, path) = folders[i];
                if (!LocalFolder().IsMatch(path) || path.Split('\\').Any(p => p is "." or ".."))
                {
                    problems.Add(new(setting, "BadFolder", path));
                }
                else if (folders[..i].Any(f => Contains(f.Path, path) || Contains(path, f.Path)))
                {
                    // Each folder is open to one account only, which would not be true for a folder inside another.
                    problems.Add(new(setting, "SharedFolder", path));
                }
            }
        }
    }

    /// <summary>Separates the networks, which an administrator can write with commas, spaces or lines.</summary>
    internal static IReadOnlyList<string> SplitNetworks(string value) =>
        value.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Writes a mask as a length: Windows gives <c>192.0.2.0/255.255.255.0</c> for <c>192.0.2.0/24</c>.</summary>
    internal static string Shorten(string network)
    {
        if (network.Split('/') is not [var address, var last] || !last.Contains('.', StringComparison.Ordinal)
            || !IPAddress.TryParse(last, out var mask))
        {
            return network;
        }

        var length = mask.GetAddressBytes().Sum(b => int.PopCount(b));
        return length == 32 ? address : $"{address}/{length}";
    }

    /// <summary>Folder that holds a file. The paths are those of Windows, even in tests on another system.</summary>
    internal static string Parent(string path) => path.LastIndexOf('\\') is > 0 and var end ? path[..end] : "";

    /// <summary>Whether the Windows firewall accepts this network.</summary>
    private static bool IsNetwork(string value) =>
        value is "*"
        || value.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase)
        || (value.Contains('/', StringComparison.Ordinal) ? IPNetwork.TryParse(value, out _) : IsAddress(value))
        || (value.Split('-') is [var first, var last] && IsAddress(first) && IsAddress(last));

    /// <summary>Whether this is a whole address. .NET also reads <c>10</c> as 0.0.0.10.</summary>
    private static bool IsAddress(string value) =>
        IPAddress.TryParse(value, out var address) && (value.Contains(':', StringComparison.Ordinal) || address.ToString() == value);

    private static bool IsAny(IPEndPoint endpoint) =>
        endpoint.Address.Equals(IPAddress.Any) || endpoint.Address.Equals(IPAddress.IPv6Any);

    private static bool Contains(string folder, string other) =>
        (other.TrimEnd('\\') + '\\').StartsWith(folder.TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase);

    private static bool Same(string first, string second) => first.Equals(second, StringComparison.OrdinalIgnoreCase);

    private static bool Blank(string value) => string.IsNullOrWhiteSpace(value);

    /// <summary>A gMSA is written with its domain, and ends with a dollar sign.</summary>
    [GeneratedRegex(@"^[^\\/""\s]+\\[^\\/""\s]+\$\z")]
    private static partial Regex Gmsa();

    [GeneratedRegex(@"^[^\\/""\p{C}]+\\[^\\/""\p{C}]+\z")]
    private static partial Regex Member();

    [GeneratedRegex(@"^[0-9A-Fa-f]{40}\z")]
    private static partial Regex Thumbprint();

    /// <summary>A folder of a partition, but not the partition itself: its rights will be changed.</summary>
    [GeneratedRegex(@"^[A-Za-z]:(\\[^\\/:*?""<>|\p{C}]+)+\\?\z")]
    private static partial Regex LocalFolder();
}

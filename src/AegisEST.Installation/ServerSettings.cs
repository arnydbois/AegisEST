//===============================================================================================================
// Name        : ServerSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What an administrator enters to install the EST server.
// Description : Values of the assistant, with the rules that they must follow before anything is changed on the server.
//===============================================================================================================

using System.Net;

namespace AegisEST.Installation;

/// <summary>Settings of the <i>EST server</i> role.</summary>
public sealed record ServerSettings
{
    /// <summary>Folder of the configuration files, of the data and of the logs, unless others are chosen.</summary>
    public const string DefaultFolder = @"C:\ProgramData\AegisEST";

    /// <summary>
    /// Chooses the usual folder on the disk of the programs: an administrator who puts them on another disk than Windows
    /// does not want the database to fill the disk of Windows.
    /// </summary>
    /// <param name="programs">Folder of the programs, as <c>D:\AegisEST</c>.</param>
    public static string FolderFor(string programs)
    {
        ArgumentNullException.ThrowIfNull(programs);

        // At the root of the disk, because any user can often rename a folder that is not closed.
        return programs.StartsWith(DefaultFolder[..2], StringComparison.OrdinalIgnoreCase) || !Rules.IsLocal(programs)
            ? DefaultFolder : programs[..2] + @"\AegisEST-data";
    }

    /// <summary>Gives the usual settings, with every folder in another one.</summary>
    /// <param name="folder">Folder of the configuration files.</param>
    public static ServerSettings In(string folder) => new()
    {
        Database = folder + @"\data\aegisest.db",
        ControlLogs = folder + @"\logs\control",
        GatewayLogs = folder + @"\logs\gateway",
    };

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

    /// <summary>Address that the shortcut on the desktop opens. Empty if there is no shortcut.</summary>
    public string DesktopShortcut { get; init; } = "";

    /// <summary>
    /// DNS name of the web interface, to which the browsers of this server give the Windows session of their user. Empty
    /// if the usual rules of Windows apply.
    /// </summary>
    public string WindowsSignIn { get; init; } = "";

    /// <summary>Folder of the database.</summary>
    public string DataFolder => Rules.Parent(Database);

    /// <summary>Checks the values alone, without the server or the domain.</summary>
    /// <param name="keepsFiles">Whether each certificate may stay in files, as the current configuration says.</param>
    public IReadOnlyList<Problem> Check((bool Gateway, bool Web) keepsFiles = default)
    {
        var problems = new List<Problem>();

        problems.AddRange(Rules.CheckAccount(nameof(ControlAccount), ControlAccount));
        problems.AddRange(Rules.CheckAccount(nameof(GatewayAccount), GatewayAccount));
        if (ControlAccount.Equals(GatewayAccount, StringComparison.OrdinalIgnoreCase))
        {
            // A gateway taken over from the network could otherwise revoke, and read the database.
            problems.Add(new(nameof(GatewayAccount), "SameAccount"));
        }

        problems.AddRange(Rules.CheckAuthority(nameof(Authority), Authority));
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

        if ((DesktopShortcut.Length > 0 && !Rules.IsWebAddress(DesktopShortcut))
            || (WindowsSignIn.Length > 0 && !Rules.HostName().IsMatch(WindowsSignIn)))
        {
            // Both options hold the name that the administrator typed: this field is the one to correct.
            problems.Add(new("WebName", "BadHostName"));
        }

        CheckMembers(nameof(Readers), Readers);
        CheckMembers(nameof(Operators), Operators);
        CheckMembers(nameof(Administrators), Administrators);
        if (Administrators.Count == 0)
        {
            problems.Add(new(nameof(Administrators), "NoAdministrator"));
        }

        problems.AddRange(Rules.CheckFolders(
            (nameof(Database), DataFolder), (nameof(ControlLogs), ControlLogs), (nameof(GatewayLogs), GatewayLogs)));
        return problems;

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
            if (value.Length == 0 ? !keepsFile : !Rules.Thumbprint().IsMatch(value))
            {
                problems.Add(new(setting, "NoCertificate"));
            }
        }

        void CheckNetworks(string setting, string value)
        {
            var networks = Rules.SplitNetworks(value);
            if (networks.Count == 0)
            {
                problems.Add(new(setting, "NoNetwork"));
            }

            problems.AddRange(networks.Where(n => !Rules.IsNetwork(n)).Select(n => new Problem(setting, "BadNetwork", n)));
        }

        void CheckMembers(string setting, IReadOnlyList<string> members) =>
            problems.AddRange(members.Where(m => !Rules.Member().IsMatch(m)).Select(m => new Problem(setting, "BadMember", m)));
    }

    private static bool IsAny(IPEndPoint endpoint) =>
        endpoint.Address.Equals(IPAddress.Any) || endpoint.Address.Equals(IPAddress.IPv6Any);
}

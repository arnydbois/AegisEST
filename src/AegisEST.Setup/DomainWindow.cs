//===============================================================================================================
// Name        : DomainWindow.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Assistant that prepares the domain.
// Description : Servers, managed accounts and access groups. The page of the checks shows everything that will be created.
//               The work is in DomainPreparation.cs.
//===============================================================================================================

using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Window of the assistant, on any computer of the domain.</summary>
internal sealed class DomainWindow : Wizard
{
    private readonly bool _live;
    private readonly TextBox _webName = new();
    private readonly TextBox _webAddress = new();
    private readonly TextBox _estServer = new();
    private readonly ComboBox _authorityServer = new();
    private readonly TextBox _control = new();
    private readonly TextBox _gateway = new();
    private readonly TextBox _publisher = new();
    private readonly (TextBox Name, CheckBox Exists) _readers;
    private readonly (TextBox Name, CheckBox Exists) _operators;
    private readonly (TextBox Name, CheckBox Exists) _administrators;

    /// <summary>Opens the assistant with a name in the domain of this computer.</summary>
    public DomainWindow()
        : this(Fill(new() { WebName = Propose(IPGlobalProperties.GetIPGlobalProperties().DomainName) }))
    {
        _live = true;
        Load += async (_, _) => await ListServers();
    }

    /// <summary>Creates the window with some values, only to draw it.</summary>
    internal DomainWindow(DomainSettings current)
        : base("DomainTitle", "Prepare", new("Checks", "Intro.Plan"), new("Preparation"))
    {
        var servers = new Page("Servers");
        servers.AddField(nameof(DomainSettings.WebName), _webName).Text = current.WebName;
        servers.AddField(nameof(DomainSettings.EstServer), _estServer).Text = current.EstServer;
        servers.AddField(nameof(DomainSettings.WebAddress), _webAddress).Text = current.WebAddress;
        servers.AddField(nameof(DomainSettings.AuthorityServer), _authorityServer).Text = current.AuthorityServer;

        var accounts = new Page("ManagedAccounts");
        accounts.AddField(nameof(DomainSettings.ControlName), _control).Text = current.ControlName;
        accounts.AddField(nameof(DomainSettings.GatewayName), _gateway).Text = current.GatewayName;
        accounts.AddField(nameof(DomainSettings.PublisherName), _publisher).Text = current.PublisherName;

        var groups = new Page("Groups");
        _administrators = AddGroup(groups, nameof(DomainSettings.AdministratorGroup), current.AdministratorGroup);
        _operators = AddGroup(groups, nameof(DomainSettings.OperatorGroup), current.OperatorGroup);
        _readers = AddGroup(groups, nameof(DomainSettings.ReaderGroup), current.ReaderGroup);
        Build(servers, accounts, groups);
    }

    /// <summary>Adds the name and the address of this computer, if it is the EST server.</summary>
    private static DomainSettings Fill(DomainSettings settings) => Directory.Exists(Path.Combine(Programs, "control"))
        ? settings with { EstServer = Environment.MachineName, WebAddress = LocalAddress.Find() } : settings;

    protected override IReadOnlyList<InstallationStep> Steps => DomainPreparation.Steps;

    /// <summary>Gives the settings as they are in the window.</summary>
    internal DomainSettings Collect() => new()
    {
        WebName = _webName.Text.Trim(),
        WebAddress = _webAddress.Text.Trim(),
        EstServer = _estServer.Text.Trim(),
        AuthorityServer = _authorityServer.Text.Trim(),
        ControlName = _control.Text.Trim(),
        GatewayName = _gateway.Text.Trim(),
        PublisherName = _publisher.Text.Trim(),
        ReaderGroup = Read(_readers),
        OperatorGroup = Read(_operators),
        AdministratorGroup = Read(_administrators),
    };

    protected override IReadOnlyList<Problem>? Problems() => _live ? Collect().Check() : null;

    protected override Func<IReadOnlyList<Finding>> Checks()
    {
        var settings = Collect();
        return () => DomainPreparation.Check(settings);
    }

    protected override Func<Task> Installation(string programs, IProgress<InstallationStep> progress)
    {
        var settings = Collect();
        return () => DomainPreparation.ApplyAsync(settings, progress);
    }

    protected override (string Text, string? Address) Farewell()
    {
        var settings = Collect();
        return (Texts.Get(
            "DomainDone", settings.GatewayName + "$", settings.ControlName + "$", settings.PublisherName + "$", settings.EstServer, settings.AuthorityServer), null);
    }

    internal static string Propose(string domain) => domain.Length == 0 ? "" : $"aegisest.{domain}";

    private static AccessGroup Read((TextBox Name, CheckBox Exists) group) => new(group.Name.Text.Trim(), group.Exists.Checked);

    /// <summary>Adds a group, which is created unless the administrator says that it exists.</summary>
    private static (TextBox Name, CheckBox Exists) AddGroup(Page page, string setting, AccessGroup current)
    {
        var name = page.AddField(setting, new TextBox { Text = current.Name });
        var exists = page.Add(new CheckBox { Text = Texts.Get("ExistingGroup"), AutoSize = true, Checked = current.Exists, Margin = new(0, 2, 0, 6) });
        exists.AccessibleDescription = name.AccessibleName;
        return (name, exists);
    }

    /// <summary>Proposes the servers of the authorities of the domain. Without an answer, the name can still be typed.</summary>
    private async Task ListServers()
    {
        try
        {
            var found = await Task.Run(DomainDirectory.ListAuthorities);
            string[] servers = [.. found.Select(a => a.Address.Split('.', '\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase)];
            _authorityServer.Items.AddRange(servers);
            if (_authorityServer.Text.Length == 0 && servers is [var only])
            {
                _authorityServer.Text = only;
            }
        }
        catch (Exception e) when (e is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            // The checks tell what is wrong with the domain.
        }
    }
}

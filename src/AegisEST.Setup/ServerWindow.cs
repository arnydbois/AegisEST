//===============================================================================================================
// Name        : ServerWindow.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Assistant that configures the EST server.
// Description : Five pages of settings, and a button to request a certificate. The checks and the installation are in Wizard.cs.
//===============================================================================================================

using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Window of the assistant.</summary>
internal sealed class ServerWindow : Wizard
{
    private readonly ServerInstallation? _installation;
    private readonly ServerSettings _current;
    private readonly (bool Gateway, bool Web) _keepsFiles;
    private IReadOnlyList<ServerCertificate> _certificates;

    private readonly TextBox _controlAccount = new();
    private readonly TextBox _gatewayAccount = new();
    private readonly ComboBox _authority = new();
    private readonly TextBox _gatewayListen = new();
    private readonly ComboBox _gatewayCertificate = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _gatewayNetworks = new();
    private readonly TextBox _webListen = new();
    private readonly ComboBox _webCertificate = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly ComboBox _webName = new();
    private readonly CheckBox _shortcut = new() { Text = Texts.Get("DesktopShortcut"), AutoSize = true, Margin = new(0, 10, 0, 6) };
    private readonly CheckBox _signIn = new() { Text = Texts.Get("WindowsSignIn"), AutoSize = true, Margin = new(0, 0, 0, 6) };
    private readonly TextBox _webNetworks = new();
    private readonly TextBox _administrators = Lines();
    private readonly TextBox _operators = Lines();
    private readonly TextBox _readers = Lines();
    private readonly TextBox _data = new();
    private readonly TextBox _controlLogs = new();
    private readonly TextBox _gatewayLogs = new();

    private static IPGlobalProperties Computer => IPGlobalProperties.GetIPGlobalProperties();

    /// <summary>Opens the assistant with the settings of this server.</summary>
    public ServerWindow(ServerInstallation installation)
        : this(installation.Settings, installation.KeepsFiles, installation.Exists, ServerCertificates.List(), (Programs, installation.Folder))
    {
        _installation = installation;
        Load += async (_, _) => await ListAuthorities();
    }

    /// <summary>Creates the window with some values. Without an installation, it can only be drawn.</summary>
    internal ServerWindow(
        ServerSettings current, (bool Gateway, bool Web) keepsFiles, bool exists, IReadOnlyList<ServerCertificate> certificates,
        (string Programs, string Configuration) places)
        : base("Title")
    {
        _current = current;
        _keepsFiles = keepsFiles;
        _certificates = certificates;
        var accounts = new Page("Accounts");
        accounts.AddField(nameof(ServerSettings.ControlAccount), _controlAccount);
        accounts.AddField(nameof(ServerSettings.GatewayAccount), _gatewayAccount);
        accounts.AddField(nameof(ServerSettings.Authority), _authority);
        var devices = new Page("Devices");
        devices.AddField(nameof(ServerSettings.GatewayListen), _gatewayListen);
        devices.AddField(nameof(ServerSettings.GatewayCertificate), _gatewayCertificate);
        AddRequest(devices, _gatewayCertificate, () => $"{Computer.HostName}.{Computer.DomainName}".Trim('.'));
        devices.AddField(nameof(ServerSettings.GatewayNetworks), _gatewayNetworks);
        var web = new Page("Web");
        web.AddField(nameof(ServerSettings.WebListen), _webListen);
        web.AddField(nameof(ServerSettings.WebCertificate), _webCertificate);
        AddRequest(web, _webCertificate, () => _webName.Text.Trim() is { Length: > 0 } name
            ? name : DomainWindow.Propose(Computer.DomainName));
        web.AddField("WebName", _webName);
        web.AddField(nameof(ServerSettings.WebNetworks), _webNetworks);
        web.Add(_shortcut);
        web.Add(_signIn);
        var access = new Page("Access");
        access.AddField(nameof(ServerSettings.Administrators), _administrators);
        access.AddField(nameof(ServerSettings.Operators), _operators);
        access.AddField(nameof(ServerSettings.Readers), _readers);
        var folders = new Page("Folders", exists ? "Intro.FixedFolders" : null);
        folders.AddPlaces(places.Programs, places.Configuration);
        folders.AddField(nameof(ServerSettings.Database), _data).ReadOnly = exists;
        folders.AddField(nameof(ServerSettings.ControlLogs), _controlLogs).ReadOnly = exists;
        folders.AddField(nameof(ServerSettings.GatewayLogs), _gatewayLogs).ReadOnly = exists;
        Build(accounts, devices, web, access, folders);

        Fill();
        _webCertificate.SelectedIndexChanged += (_, _) => ProposeName();
    }

    /// <summary>Gives the settings as they are in the window.</summary>
    internal ServerSettings Collect() => _current with
    {
        ControlAccount = _controlAccount.Text.Trim(),
        GatewayAccount = _gatewayAccount.Text.Trim(),
        Authority = _authority.Text.Trim(),
        GatewayListen = _gatewayListen.Text.Trim(),
        GatewayCertificate = Chosen(_gatewayCertificate),
        GatewayNetworks = _gatewayNetworks.Text.Trim(),
        WebListen = _webListen.Text.Trim(),
        WebCertificate = Chosen(_webCertificate),
        WebNetworks = _webNetworks.Text.Trim(),
        DesktopShortcut = _shortcut.Checked ? Address() : "",
        WindowsSignIn = _signIn.Checked ? _webName.Text.Trim() : "",
        Administrators = Split(_administrators),
        Operators = Split(_operators),
        Readers = Split(_readers),
        // The file keeps its name, which an administrator could have chosen in the configuration.
        Database = $@"{_data.Text.Trim().TrimEnd('\\')}\{Path.GetFileName(_current.Database)}",
        ControlLogs = _controlLogs.Text.Trim(),
        GatewayLogs = _gatewayLogs.Text.Trim(),
    };

    /// <summary>Puts the current settings in the fields.</summary>
    private void Fill()
    {
        _controlAccount.Text = _current.ControlAccount;
        _gatewayAccount.Text = _current.GatewayAccount;
        _authority.Text = _current.Authority;
        _gatewayListen.Text = _current.GatewayListen;
        _gatewayNetworks.Text = _current.GatewayNetworks;
        _webListen.Text = _current.WebListen;
        _webNetworks.Text = _current.WebNetworks;
        _shortcut.Checked = _current.DesktopShortcut.Length > 0;

        _signIn.Checked = _current.WindowsSignIn.Length > 0;

        // A certificate can have several names: these options tell which one is used.
        _webName.Text = _current.WindowsSignIn.Length > 0 ? _current.WindowsSignIn : WebShortcut.NameOf(_current.DesktopShortcut);
        Join(_administrators, _current.Administrators);
        Join(_operators, _current.Operators);
        Join(_readers, _current.Readers);
        _data.Text = _current.DataFolder;
        _controlLogs.Text = _current.ControlLogs;
        _gatewayLogs.Text = _current.GatewayLogs;
        Offer(_gatewayCertificate, _current.GatewayCertificate, _keepsFiles.Gateway);
        Offer(_webCertificate, _current.WebCertificate, _keepsFiles.Web);
        ProposeName();
    }

    /// <summary>Adds the button that requests a certificate. It opens a window, because the request is sent at once.</summary>
    /// <param name="page">Page of the certificate.</param>
    /// <param name="list">List that receives the new certificate.</param>
    /// <param name="propose">Gives the name to propose.</param>
    private void AddRequest(Page page, ComboBox list, Func<string> propose)
    {
        var button = page.Add(new Button { Text = Texts.Get("RequestCertificate"), AutoSize = true, Margin = new(0, 2, 0, 4) });
        button.Click += (_, _) =>
        {
            using var request = new CertificateWindow(_authority.Text.Trim(), propose());
            if (request.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            // The other list shows the new certificate too, and keeps its choice.
            _certificates = ServerCertificates.List();
            var (gateway, web) = (Chosen(_gatewayCertificate), Chosen(_webCertificate));
            Offer(_gatewayCertificate, list == _gatewayCertificate ? request.Thumbprint : gateway, _keepsFiles.Gateway);
            Offer(_webCertificate, list == _webCertificate ? request.Thumbprint : web, _keepsFiles.Web);
        };
    }

    /// <summary>Lists the certificates, with the one in use even if it cannot be used any more.</summary>
    private void Offer(ComboBox list, string current, bool keepsFiles)
    {
        list.Items.Clear();
        list.DisplayMember = nameof(Choice.Text);
        if (keepsFiles)
        {
            list.Items.Add(new Choice("", Texts.Get("CertificateFiles")));
        }

        foreach (var certificate in _certificates)
        {
            list.Items.Add(new Choice(
                certificate.Thumbprint, Texts.Get("Certificate", certificate.Subject, certificate.Issuer, certificate.End.LocalDateTime)));
        }

        var choices = list.Items.Cast<Choice>().ToList();
        if (current.Length > 0 && !choices.Exists(c => c.Thumbprint == current))
        {
            list.Items.Add(new Choice(current, Texts.Get("CertificateOther", current)));
        }

        list.SelectedIndex = list.Items.Cast<Choice>().ToList().FindIndex(c => c.Thumbprint == current);
    }

    /// <summary>Proposes the names of the certificate of the web interface.</summary>
    private void ProposeName()
    {
        var names = _certificates.FirstOrDefault(c => c.Thumbprint == Chosen(_webCertificate))?.Names ?? [];
        var typed = _webName.Text;
        _webName.Items.Clear();
        _webName.Items.AddRange([.. names]);
        _webName.Text = names.Count > 0 && !names.Contains(typed, StringComparer.OrdinalIgnoreCase) ? names[0] : typed;
    }

    protected override IReadOnlyList<InstallationStep> Steps => ServerInstallation.Steps;

    protected override IReadOnlyList<Problem>? Problems() => _installation?.Check(Collect());

    protected override Func<IReadOnlyList<Finding>> Checks()
    {
        var (settings, name) = (Collect(), _webName.Text.Trim());
        var installed = _installation!.Exists ? _installation.Settings : null;
        return () => ServerChecks.Run(settings, name, installed);
    }

    protected override Func<Task> Installation(string programs, IProgress<InstallationStep> progress)
    {
        var settings = Collect();
        return () => _installation!.ApplyAsync(settings, programs, progress, CancellationToken.None);
    }

    protected override (string Text, string? Address) Farewell()
    {
        return (Texts.Get("Done", _controlAccount.Text.Trim()), _webName.Text.Trim().Length > 0 ? Address() : null);
    }

    private string Address() => WebShortcut.Address(_webName.Text.Trim(), _webListen.Text.Trim());

    /// <summary>Lists the authorities of the domain. Without an answer, the address can still be typed.</summary>
    private async Task ListAuthorities()
    {
        try
        {
            var found = await Task.Run(DomainDirectory.ListAuthorities);
            _authority.Items.AddRange([.. found.Select(a => a.Address)]);
            if (_authority.Text.Length == 0 && found is [var only])
            {
                _authority.Text = only.Address;
            }
        }
        catch (Exception e) when (e is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            // The checks tell what is wrong with the domain.
        }
    }

    private static string Chosen(ComboBox list) => (list.SelectedItem as Choice)?.Thumbprint ?? "";

    private static string[] Split(TextBox box) =>
        box.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static void Join(TextBox box, IReadOnlyList<string> lines) => box.Text = string.Join(Environment.NewLine, lines);

    private static TextBox Lines() => new() { Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical, Height = 62 };

    /// <summary>A certificate in a list.</summary>
    private sealed record Choice(string Thumbprint, string Text);
}

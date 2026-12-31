//===============================================================================================================
// Name        : ServerWindow.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Assistant that configures the EST server.
// Description : Five pages of settings, the checks, then the installation. Nothing changes before "Install". The
//               assistant can be opened again to change the settings.
//===============================================================================================================

using System.ComponentModel;
using System.Runtime.InteropServices;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Window of the assistant.</summary>
internal sealed class ServerWindow : Form
{
    private readonly ServerInstallation? _installation;
    private readonly ServerSettings _current;
    private readonly (bool Gateway, bool Web) _keepsFiles;
    private readonly IReadOnlyList<ServerCertificate> _certificates;

    private readonly TextBox _controlAccount = new();
    private readonly TextBox _gatewayAccount = new();
    private readonly ComboBox _authority = new();
    private readonly TextBox _gatewayListen = new();
    private readonly ComboBox _gatewayCertificate = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _gatewayNetworks = new();
    private readonly TextBox _webListen = new();
    private readonly ComboBox _webCertificate = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly ComboBox _webName = new();
    private readonly TextBox _webNetworks = new();
    private readonly TextBox _administrators = Lines();
    private readonly TextBox _operators = Lines();
    private readonly TextBox _readers = Lines();
    private readonly TextBox _data = new();
    private readonly TextBox _controlLogs = new();
    private readonly TextBox _gatewayLogs = new();

    private readonly FlowLayoutPanel _names = new()
    {
        Dock = DockStyle.Left,
        FlowDirection = FlowDirection.TopDown,
        WrapContents = false,
        Width = 190,
        Padding = new(16, 24, 8, 8),
        BackColor = Color.FromArgb(0xe3, 0xed, 0xf9),
    };

    private readonly Panel _content = new() { Dock = DockStyle.Fill, BackColor = SystemColors.Window };
    private readonly Button _back = NewButton("Back");
    private readonly Button _next = NewButton("Next");
    private readonly Button _cancel = NewButton("Cancel");
    private readonly List<Page> _pages;
    private readonly Page _checks = new("Checks");
    private readonly Page _progress = new("Installation");
    private readonly TableLayoutPanel _findings = List();
    private readonly TableLayoutPanel _steps = List();
    private readonly Label _verdict = new() { AutoSize = true, Margin = new(0, 12, 0, 6) };
    private readonly Label _result = new() { AutoSize = true, Margin = new(0, 12, 0, 6) };
    private readonly LinkLabel _link = new() { AutoSize = true, Visible = false };
    private int _index;
    private bool _busy;
    private bool _done;

    /// <summary>Opens the assistant with the settings of this server.</summary>
    public ServerWindow(ServerInstallation installation)
        : this(installation.Settings, installation.KeepsFiles, installation.Exists, ServerCertificates.List())
    {
        _installation = installation;
        Load += async (_, _) => await ListAuthorities();
    }

    /// <summary>Creates the window with some values. Without an installation, it can only be drawn.</summary>
    internal ServerWindow(
        ServerSettings current, (bool Gateway, bool Web) keepsFiles, bool exists, IReadOnlyList<ServerCertificate> certificates)
    {
        _current = current;
        _keepsFiles = keepsFiles;
        _certificates = certificates;
        Text = Texts.Get("Title");
        using (var icon = typeof(ServerWindow).Assembly.GetManifestResourceStream("aegisest.ico")!)
        {
            Icon = new(icon);
        }

        Font = new("Segoe UI", 9.75f);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new(96, 96);
        ClientSize = new(860, 620);
        MinimumSize = new(700, 480);
        StartPosition = FormStartPosition.CenterScreen;

        var accounts = new Page("Accounts");
        accounts.AddField(nameof(ServerSettings.ControlAccount), _controlAccount);
        accounts.AddField(nameof(ServerSettings.GatewayAccount), _gatewayAccount);
        accounts.AddField(nameof(ServerSettings.Authority), _authority);
        var devices = new Page("Devices");
        devices.AddField(nameof(ServerSettings.GatewayListen), _gatewayListen);
        devices.AddField(nameof(ServerSettings.GatewayCertificate), _gatewayCertificate);
        devices.AddField(nameof(ServerSettings.GatewayNetworks), _gatewayNetworks);
        var web = new Page("Web");
        web.AddField(nameof(ServerSettings.WebListen), _webListen);
        web.AddField(nameof(ServerSettings.WebCertificate), _webCertificate);
        web.AddField("WebName", _webName);
        web.AddField(nameof(ServerSettings.WebNetworks), _webNetworks);
        var access = new Page("Access");
        access.AddField(nameof(ServerSettings.Administrators), _administrators);
        access.AddField(nameof(ServerSettings.Operators), _operators);
        access.AddField(nameof(ServerSettings.Readers), _readers);
        var folders = new Page("Folders", exists ? "Intro.FixedFolders" : null);
        folders.AddField(nameof(ServerSettings.Database), _data).ReadOnly = exists;
        folders.AddField(nameof(ServerSettings.ControlLogs), _controlLogs).ReadOnly = exists;
        folders.AddField(nameof(ServerSettings.GatewayLogs), _gatewayLogs).ReadOnly = exists;
        _checks.Add(_findings);
        _checks.Add(_verdict);
        _progress.Add(_steps);
        _progress.Add(_result);
        _progress.Add(_link);
        _link.LinkClicked += (_, _) => OpenWebInterface();
        _pages = [accounts, devices, web, access, folders, _checks, _progress];

        Fill();
        _webCertificate.SelectedIndexChanged += (_, _) => ProposeName();

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true,
            Padding = new(12),
            TabIndex = 1,
        };
        buttons.Controls.AddRange([_cancel, _next, _back]);
        _back.Click += (_, _) => Go(_index - 1);
        _next.Click += async (_, _) => await Next();
        _cancel.Click += (_, _) => Close();
        AcceptButton = _next;
        CancelButton = _cancel;
        foreach (var page in _pages)
        {
            _content.Controls.Add(page);
            _names.Controls.Add(new Label { Text = page.Title, AutoSize = true, Margin = new(0, 0, 0, 12) });
        }

        Controls.AddRange([_content, _names, buttons]);
        Go(0);
    }

    /// <summary>Pages, for the drawings.</summary>
    internal IReadOnlyList<Page> Pages => _pages;

    /// <summary>Keeps the window open during the installation.</summary>
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        e.Cancel = _busy && e.CloseReason == CloseReason.UserClosing;
        base.OnFormClosing(e);
    }

    /// <summary>Shows a page.</summary>
    internal void Go(int index)
    {
        _index = index;
        for (var i = 0; i < _pages.Count; i++)
        {
            _pages[i].Visible = i == index;
            _names.Controls[i].Font = new(Font, i == index ? FontStyle.Bold : FontStyle.Regular);
            _names.Controls[i].ForeColor = i == index ? Page.Accent : SystemColors.ControlText;
        }

        _next.Text = Texts.Get(_pages[index] == _checks || _pages[index] == _progress ? "Install" : "Next");
        UpdateButtons();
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
        Administrators = Split(_administrators),
        Operators = Split(_operators),
        Readers = Split(_readers),
        // The file keeps its name, which an administrator could have chosen in the configuration.
        Database = $@"{_data.Text.Trim().TrimEnd('\\')}\{Path.GetFileName(_current.Database)}",
        ControlLogs = _controlLogs.Text.Trim(),
        GatewayLogs = _gatewayLogs.Text.Trim(),
    };

    /// <summary>Shows the results of the checks, and allows the installation unless it would fail.</summary>
    internal void ShowFindings(IReadOnlyList<Finding> findings)
    {
        Clear(_findings);
        foreach (var finding in findings)
        {
            var (mark, color) = finding.Level switch
            {
                FindingLevel.Good => ("✓", Color.DarkGreen),
                FindingLevel.Warning => ("!", Color.DarkOrange),
                _ => ("✗", Page.Danger),
            };
            AddLine(_findings, mark, color, Texts.Of(finding));
        }

        _verdict.Text = Texts.Get($"CheckResult.{findings.Select(f => f.Level).DefaultIfEmpty(FindingLevel.Good).Max()}");
        _next.Enabled = !_busy && findings.All(f => f.Level != FindingLevel.Error);
    }

    /// <summary>Shows how far the installation is.</summary>
    /// <param name="current">Step in progress, or <see langword="null"/> when all are done.</param>
    /// <param name="failed">Whether this step failed.</param>
    internal void ShowSteps(InstallationStep? current, bool failed = false)
    {
        Clear(_steps);
        foreach (var step in Enum.GetValues<InstallationStep>())
        {
            var (mark, color) = current is null || step < current ? ("✓", Color.DarkGreen)
                : step > current ? ("", Color.Empty)
                : failed ? ("✗", Page.Danger) : ("›", Page.Accent);
            AddLine(_steps, mark, color, Texts.Get($"Step.{step}"));
        }
    }

    /// <summary>Shows the end of the installation, with what remains to be done.</summary>
    internal void ShowDone()
    {
        _done = true;
        ShowSteps(null);
        _result.Text = Texts.Get("Done", _controlAccount.Text.Trim());
        if (_webName.Text.Trim().Length > 0)
        {
            var port = _webListen.Text[(_webListen.Text.LastIndexOf(':') + 1)..].Trim();
            _link.Text = $"https://{_webName.Text.Trim()}:{port}/";
            _link.Visible = true;
        }

        UpdateButtons();
    }

    /// <summary>Goes to the next page, or begins the installation.</summary>
    private async Task Next()
    {
        if (_installation is null)
        {
            return;
        }

        var page = _pages[_index];
        if (page == _checks || page == _progress)
        {
            await Install(_installation);
            return;
        }

        if (!page.Show(_installation.Check(Collect())))
        {
            return;
        }

        Go(_index + 1);
        if (_pages[_index] == _checks)
        {
            await Check(_installation);
        }
    }

    /// <summary>Runs the checks without blocking the window.</summary>
    private async Task Check(ServerInstallation installation)
    {
        var settings = Collect();

        // A value of a page already passed can be refused after a change on a later one.
        var problems = installation.Check(settings);
        if (_pages.FindIndex(p => !p.Show(problems)) is >= 0 and var wrong)
        {
            Go(wrong);
            return;
        }

        SetBusy(true);
        Clear(_findings);
        _verdict.Text = Texts.Get("Checking");
        var name = _webName.Text.Trim();
        var findings = await Task.Run(() => ServerChecks.Run(settings, name, installation.Exists ? installation.Settings : null));
        SetBusy(false);
        ShowFindings(findings);
    }

    /// <summary>Applies the settings, and shows each step.</summary>
    private async Task Install(ServerInstallation installation)
    {
        Go(_pages.IndexOf(_progress));
        _result.Text = "";
        SetBusy(true);
        var settings = Collect();

        // This program is in the folder "setup", next to those of the other programs.
        var programs = Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd('\\'))!;
        var progress = new Progress<InstallationStep>(s => ShowSteps(s));
        try
        {
            await Task.Run(() => installation.ApplyAsync(settings, programs, progress, CancellationToken.None));
            SetBusy(false);
            ShowDone();
        }
        catch (InstallationException e)
        {
            SetBusy(false);
            ShowSteps(e.Step, failed: true);
            _result.Text = Texts.Get("Failed", Texts.Get($"Step.{e.Step}"), e.Message);
        }
    }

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

    /// <summary>Lists the certificates, with the one in use even if it cannot be used any more.</summary>
    private void Offer(ComboBox list, string current, bool keepsFiles)
    {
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

    /// <summary>Opens the web interface in the browser.</summary>
    private void OpenWebInterface()
    {
        try
        {
            using var browser = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(_link.Text) { UseShellExecute = true });
        }
        catch (Win32Exception)
        {
            // A server can have no browser: the address stays readable.
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        UseWaitCursor = busy;
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        _back.Enabled = !_busy && !_done && _index > 0;
        _next.Enabled = !_busy && !_done;
        _next.Visible = !_done;
        _cancel.Enabled = !_busy;
        _cancel.Text = Texts.Get(_done ? "Close" : "Cancel");
    }

    private static string Chosen(ComboBox list) => (list.SelectedItem as Choice)?.Thumbprint ?? "";

    private static string[] Split(TextBox box) =>
        box.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static void Join(TextBox box, IReadOnlyList<string> lines) => box.Text = string.Join(Environment.NewLine, lines);

    private static TextBox Lines() => new() { Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical, Height = 62 };

    private static Button NewButton(string name) =>
        new() { Text = Texts.Get(name), AutoSize = true, MinimumSize = new(100, 30), Margin = new(6, 0, 0, 0) };

    /// <summary>Creates a list with a mark in front of each line.</summary>
    private static TableLayoutPanel List()
    {
        var list = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Top,
            ColumnCount = 2,
            Margin = new(0),
        };
        list.ColumnStyles.Add(new(SizeType.Absolute, 26));
        list.ColumnStyles.Add(new(SizeType.Percent, 100));
        return list;
    }

    private static void AddLine(TableLayoutPanel list, string mark, Color color, string text)
    {
        var row = list.RowCount++;
        list.RowStyles.Add(new(SizeType.AutoSize));
        list.Controls.Add(new Label { Text = mark, AutoSize = true, ForeColor = color, Margin = new(0, 3, 0, 3), Font = new(list.Font, FontStyle.Bold) }, 0, row);
        list.Controls.Add(new Label { Text = text, AutoSize = true, Margin = new(0, 3, 0, 3) }, 1, row);
    }

    private static void Clear(TableLayoutPanel list)
    {
        while (list.Controls.Count > 0)
        {
            list.Controls[0].Dispose();
        }

        list.RowStyles.Clear();
        list.RowCount = 0;
    }

    /// <summary>A certificate in a list.</summary>
    private sealed record Choice(string Thumbprint, string Text);
}

//===============================================================================================================
// Name        : CertificateWindow.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Window that requests a certificate for this server.
// Description : Name and template, then the answer of the authority. The window only closes with a certificate, or when the
//               administrator gives up.
//===============================================================================================================

using System.Runtime.InteropServices;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Requests a certificate from the authority of the assistant.</summary>
internal sealed class CertificateWindow : Form
{
    private readonly string _authority;
    private readonly TextBox _name = new();
    private readonly ComboBox _templates = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly Label _answer = new() { AutoSize = true, Margin = new(0, 10, 0, 0) };
    private readonly Button _request = new() { Text = Texts.Get("Request"), AutoSize = true, MinimumSize = new(100, 30), Enabled = false };
    private readonly Button _cancel = new() { Text = Texts.Get("Cancel"), AutoSize = true, MinimumSize = new(100, 30), DialogResult = DialogResult.Cancel };
    private bool _busy;

    /// <summary>Opens the window for an authority.</summary>
    /// <param name="authority">Authority, as <c>server\name of the authority</c>. It can be empty.</param>
    /// <param name="name">Name to propose.</param>
    public CertificateWindow(string authority, string name)
        : this(authority, name, [])
    {
        Load += async (_, _) => await ListTemplates();
    }

    /// <summary>Creates the window with some values, only to draw it.</summary>
    internal CertificateWindow(string name, IReadOnlyList<ServerTemplate> templates)
        : this(@"ca.example.com\Example CA", name, templates)
    {
    }

    private CertificateWindow(string authority, string name, IReadOnlyList<ServerTemplate> templates)
    {
        _authority = authority;
        Text = Texts.Get("CertificateTitle");
        Font = new("Segoe UI", 9.75f);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new(96, 96);
        ClientSize = new(620, 400);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = ShowInTaskbar = false;
        BackColor = SystemColors.Window;
        StartPosition = FormStartPosition.CenterParent;

        var content = new TableLayoutPanel { Dock = DockStyle.Fill, AutoScroll = true, ColumnCount = 1, Padding = new(20, 16, 20, 8) };
        content.ColumnStyles.Add(new(SizeType.Percent, 100));
        Add(content, new Label { Text = Texts.Get("Intro.Certificate", authority), AutoSize = true });
        AddField(content, "CertificateName", _name);
        AddField(content, "CertificateTemplate", _templates);
        Add(content, _answer);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Padding = new(12), BackColor = SystemColors.Control };
        buttons.Controls.AddRange([_cancel, _request]);
        Controls.AddRange([content, buttons]);
        AcceptButton = _request;
        CancelButton = _cancel;
        _request.Click += async (_, _) => await Send();

        _name.Text = name;
        Offer(templates);
    }

    /// <summary>Thumbprint of the certificate obtained.</summary>
    public string Thumbprint { get; private set; } = "";

    /// <summary>Keeps the window open while the authority answers: the certificate would be forgotten.</summary>
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        e.Cancel = _busy && e.CloseReason != CloseReason.WindowsShutDown;
        base.OnFormClosing(e);
    }

    /// <summary>Reads the templates in the directory, without blocking the window.</summary>
    private async Task ListTemplates()
    {
        if (_authority.Length == 0)
        {
            Answer(Texts.Get("NoAuthority"), failed: true);
            return;
        }

        SetBusy(true, "SearchingTemplates");
        try
        {
            var templates = await Task.Run(() => DomainDirectory.ListServerTemplates(_authority));
            SetBusy(false);
            Offer(templates);
            Answer(templates.Count == 0 ? Texts.Get("NoTemplate") : "", failed: true);
        }
        catch (Exception e) when (e is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            SetBusy(false);
            Answer(e.Message, failed: true);
        }
    }

    private void Offer(IReadOnlyList<ServerTemplate> templates)
    {
        _templates.DisplayMember = nameof(Choice.Text);
        _templates.Items.AddRange([.. templates.Select(t => new Choice(t, Texts.Get("CertificateTemplate", t.Title, t.Algorithm, t.Size)))]);
        _templates.SelectedIndex = templates.Count > 0 ? 0 : -1;
        _request.Enabled = templates.Count > 0;
    }

    /// <summary>Sends the request, and closes the window with the certificate.</summary>
    private async Task Send()
    {
        var name = _name.Text.Trim();
        if (CertificateEnrollment.Check(name) is { } problem)
        {
            Answer(Texts.Of(problem), failed: true);
            return;
        }

        var template = ((Choice)_templates.SelectedItem!).Template;
        SetBusy(true, "Requesting");
        try
        {
            Thumbprint = await Task.Run(() => CertificateEnrollment.Request(_authority, template, name));
            SetBusy(false);
            DialogResult = DialogResult.OK;
        }
        catch (InvalidDataException e)
        {
            SetBusy(false);
            Answer(e.Message, failed: true);
        }
    }

    private void SetBusy(bool busy, string? text = null)
    {
        _busy = busy;
        UseWaitCursor = busy;
        _request.Enabled = !busy && _templates.Items.Count > 0;
        _cancel.Enabled = _name.Enabled = _templates.Enabled = !busy;
        Answer(text is null ? "" : Texts.Get(text), failed: false);
    }

    private void Answer(string text, bool failed)
    {
        _answer.Text = text;
        _answer.ForeColor = failed ? Page.Danger : SystemColors.ControlText;
    }

    private static void AddField(TableLayoutPanel content, string setting, Control control)
    {
        var name = Texts.Get($"Field.{setting}");
        Add(content, new Label { Text = name, AutoSize = true, Margin = new(0, 12, 0, 2), Font = new("Segoe UI", 9.75f, FontStyle.Bold) });
        control.AccessibleName = name;
        control.AccessibleDescription = Texts.Get($"Hint.{setting}");
        control.Dock = DockStyle.Top;
        control.Margin = new(0, 0, 0, 2);
        Add(content, control);
        Add(content, new Label { Text = control.AccessibleDescription, AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new(0) });
    }

    private static void Add(TableLayoutPanel content, Control control)
    {
        content.RowStyles.Add(new(SizeType.AutoSize));
        content.Controls.Add(control, 0, content.RowCount++);
    }

    /// <summary>A template in the list.</summary>
    private sealed record Choice(ServerTemplate Template, string Text);
}

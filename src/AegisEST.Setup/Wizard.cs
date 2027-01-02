//===============================================================================================================
// Name        : Wizard.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What the assistants have in common.
// Description : List of the pages, buttons, checks, then installation step by step. Nothing changes before "Install",
//               except a certificate that the administrator requests. An
//               assistant can be opened again to change the settings.
//===============================================================================================================

using System.ComponentModel;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Window of an assistant. Each one adds its pages of settings and its work.</summary>
internal abstract class Wizard : Form
{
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
    private readonly List<Page> _pages = [];
    private readonly Page _checks;
    private readonly Page _progress;
    private readonly string _action;
    private readonly TableLayoutPanel _findings = List();
    private readonly TableLayoutPanel _steps = List();
    private readonly Label _verdict = new() { AutoSize = true, Margin = new(0, 12, 0, 6) };
    private readonly Label _result = new() { AutoSize = true, Margin = new(0, 12, 0, 6) };
    private readonly LinkLabel _link = new() { AutoSize = true, Visible = false };
    private int _index;
    private bool _busy;
    private bool _done;

    /// <summary>Creates the window without its pages.</summary>
    /// <param name="title">Name of the text of the title.</param>
    /// <param name="action">Name of the text of the button that begins the work.</param>
    /// <param name="checks">Page of the checks.</param>
    /// <param name="progress">Page of the work.</param>
    protected Wizard(string title, string action = "Install", Page? checks = null, Page? progress = null)
    {
        _action = action;
        _checks = checks ?? new("Checks");
        _progress = progress ?? new("Installation");
        Text = Texts.Get(title);
        using (var icon = typeof(Wizard).Assembly.GetManifestResourceStream("aegisest.ico")!)
        {
            Icon = new(icon);
        }

        Font = new("Segoe UI", 9.75f);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new(96, 96);
        ClientSize = new(860, 620);
        MinimumSize = new(700, 480);
        StartPosition = FormStartPosition.CenterScreen;
    }

    /// <summary>Folder of the programs. This one is in the folder <c>setup</c>, next to those of the others.</summary>
    internal static string Programs { get; } = Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd('\\'))!;

    /// <summary>Steps of the installation of this role.</summary>
    protected abstract IReadOnlyList<InstallationStep> Steps { get; }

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

        _next.Text = Texts.Get(_pages[index] == _checks || _pages[index] == _progress ? _action : "Next");
        UpdateButtons();
    }

    /// <summary>Shows the results of the checks, and allows the installation unless it would fail.</summary>
    internal void ShowFindings(IReadOnlyList<Finding> findings)
    {
        Clear(_findings);
        foreach (var finding in findings)
        {
            var (mark, color) = finding.Level switch
            {
                FindingLevel.Good => ("✓", Color.DarkGreen),
                FindingLevel.Planned => ("+", Page.Accent),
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
        foreach (var step in Steps)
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
        (_result.Text, var address) = Farewell();
        _link.Text = address ?? "";
        _link.Visible = address is not null;
        UpdateButtons();
    }

    /// <summary>Checks the values entered, or gives <see langword="null"/> if the window can only be drawn.</summary>
    protected abstract IReadOnlyList<Problem>? Problems();

    /// <summary>Prepares the checks with the values of the window. The result runs outside the thread of the window.</summary>
    protected abstract Func<IReadOnlyList<Finding>> Checks();

    /// <summary>Prepares the installation, in the same way.</summary>
    protected abstract Func<Task> Installation(string programs, IProgress<InstallationStep> progress);

    /// <summary>Gives what remains to be done, with the address to open if there is one.</summary>
    protected abstract (string Text, string? Address) Farewell();

    /// <summary>Adds the pages of the role, then those of the checks and of the installation.</summary>
    protected void Build(params Page[] pages)
    {
        _checks.Add(_findings);
        _checks.Add(_verdict);
        _progress.Add(_steps);
        _progress.Add(_result);
        _progress.Add(_link);
        _link.LinkClicked += (_, _) => OpenAddress();
        _pages.AddRange([.. pages, _checks, _progress]);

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

    /// <summary>Goes to the next page, or begins the installation.</summary>
    private async Task Next()
    {
        if (Problems() is not { } problems)
        {
            return;
        }

        var page = _pages[_index];
        if (page == _checks || page == _progress)
        {
            await Install();
        }
        else if (page.Show(problems))
        {
            Go(_index + 1);
            if (_pages[_index] == _checks)
            {
                await Check(problems);
            }
        }
    }

    /// <summary>Runs the checks without blocking the window.</summary>
    private async Task Check(IReadOnlyList<Problem> problems)
    {
        // A value of a page already passed can be refused after a change on a later one.
        if (_pages.FindIndex(p => !p.Show(problems)) is >= 0 and var wrong)
        {
            Go(wrong);
            return;
        }

        SetBusy(true);
        Clear(_findings);
        _verdict.Text = Texts.Get("Checking");
        var findings = await Task.Run(Checks());
        SetBusy(false);
        ShowFindings(findings);
    }

    /// <summary>Applies the settings, and shows each step.</summary>
    private async Task Install()
    {
        Go(_pages.IndexOf(_progress));
        _result.Text = "";
        SetBusy(true);
        try
        {
            await Task.Run(Installation(Programs, new Progress<InstallationStep>(s => ShowSteps(s))));
            SetBusy(false);
            ShowDone();
        }
        catch (InstallationException e)
        {
            SetBusy(false);
            ShowSteps(e.Step, failed: true);
            _result.Text = Texts.Get("Failed", Texts.Get($"Step.{e.Step}"), e.Message, Texts.Get(_action));
        }
    }

    /// <summary>Opens the address of the last page in the browser.</summary>
    private void OpenAddress()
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
}

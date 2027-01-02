//===============================================================================================================
// Name        : Page.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : A page of the assistant.
// Description : Title, explanation, then the fields one below the other, each with its hint and its problem.
//===============================================================================================================

using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>A page with its fields. The names of the texts come from the name of the page and of each setting.</summary>
internal sealed class Page : TableLayoutPanel
{
    /// <summary>Color of the names in the web interface.</summary>
    public static readonly Color Accent = Color.FromArgb(0x1f, 0x5f, 0xae);

    /// <summary>Color of the problems, the same as in the web interface.</summary>
    public static readonly Color Danger = Color.FromArgb(0xb4, 0x23, 0x18);

    private readonly Dictionary<string, Label> _problems = [];

    /// <summary>Creates an empty page.</summary>
    /// <param name="name">Name of the page.</param>
    /// <param name="introduction">Name of the explanation, if it is not the one of the page.</param>
    public Page(string name, string? introduction = null)
    {
        Title = Texts.Get($"Page.{name}");
        Dock = DockStyle.Fill;
        AutoScroll = true;
        ColumnCount = 1;
        ColumnStyles.Add(new(SizeType.Percent, 100));
        Padding = new(24, 18, 24, 12);
        Visible = false;
        var title = Add(new Label { Text = Title, AutoSize = true, ForeColor = Accent, Margin = new(0, 0, 0, 6) });
        title.Font = new(Font.FontFamily, 15);
        Add(new Label { Text = Texts.Get(introduction ?? $"Intro.{name}"), AutoSize = true, Margin = new(0, 0, 0, 12) });
    }

    /// <summary>Name of the page in the language of the window.</summary>
    public string Title { get; }

    /// <summary>Settings on this page.</summary>
    public IReadOnlyCollection<string> Settings => _problems.Keys;

    /// <summary>Adds a control below the others.</summary>
    public T Add<T>(T control)
        where T : Control
    {
        RowStyles.Add(new(SizeType.AutoSize));
        Controls.Add(control, 0, RowCount++);
        return control;
    }

    /// <summary>Adds a field with its name, its hint and a place for its problem.</summary>
    /// <param name="setting">Name of the setting, which its problems hold.</param>
    /// <param name="control">Control that holds the value.</param>
    /// <param name="text">Name of the texts, if it is not the one of the setting.</param>
    public T AddField<T>(string setting, T control, string? text = null)
        where T : Control
    {
        text ??= setting;
        var name = Texts.Get($"Field.{text}");
        Add(new Label { Text = name, AutoSize = true, Margin = new(0, 6, 0, 2) }).Font = new(Font, FontStyle.Bold);

        // Screen readers read the name and the hint with the field.
        control.AccessibleName = name;
        control.AccessibleDescription = Texts.Get($"Hint.{text}");
        control.Dock = DockStyle.Top;
        control.Margin = new(0, 0, 0, 2);
        Add(control);
        Add(new Label { Text = control.AccessibleDescription, AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new(0) });
        _problems.Add(setting, Add(new Label { AutoSize = true, ForeColor = Danger, Margin = new(0), Visible = false }));
        return control;
    }

    /// <summary>Adds an option, with its hint.</summary>
    /// <param name="setting">Name of the setting, and of its texts.</param>
    /// <param name="box">Box that holds the choice.</param>
    public void AddOption(string setting, CheckBox box)
    {
        (box.Text, box.AccessibleDescription) = (Texts.Get(setting), Texts.Get($"Hint.{setting}"));
        (box.AutoSize, box.Margin) = (true, new(0, 10, 0, 0));
        Add(box);
        Add(new Label { Text = box.AccessibleDescription, AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new(16, 0, 0, 0) });
    }

    /// <summary>Shows where the programs and the configuration are. Neither is chosen here.</summary>
    /// <param name="programs">Folder of the programs, chosen in the installer.</param>
    /// <param name="configuration">Folder of the configuration files.</param>
    public void AddPlaces(string programs, string configuration)
    {
        AddField("Programs", new TextBox { ReadOnly = true, Text = programs });
        AddField("Configuration", new TextBox { ReadOnly = true, Text = configuration });
    }

    /// <summary>Shows the problems of the fields of this page.</summary>
    /// <returns>Whether there is none.</returns>
    public bool Show(IReadOnlyList<Problem> problems)
    {
        foreach (var (setting, label) in _problems)
        {
            label.Text = string.Join(Environment.NewLine, problems.Where(p => p.Setting == setting).Select(Texts.Of));
            label.Visible = label.Text.Length > 0;
        }

        return !problems.Any(p => _problems.ContainsKey(p.Setting));
    }
}

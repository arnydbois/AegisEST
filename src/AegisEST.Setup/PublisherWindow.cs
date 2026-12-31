//===============================================================================================================
// Name        : PublisherWindow.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Assistant that configures the CRL publisher.
// Description : One page of settings. The checks and the installation are in Wizard.cs.
//===============================================================================================================

using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Window of the assistant, on the server of the authority.</summary>
internal sealed class PublisherWindow : Wizard
{
    private readonly PublisherInstallation? _installation;
    private readonly TextBox _account = new();
    private readonly ComboBox _authority = new();
    private readonly TextBox _logs = new();

    /// <summary>Opens the assistant with the settings of this server.</summary>
    public PublisherWindow(PublisherInstallation installation)
        : this(installation.Settings, PublisherInstallation.ListAuthorities(), (Programs, installation.Folder)) => _installation = installation;

    /// <summary>Creates the window with some values. Without an installation, it can only be drawn.</summary>
    internal PublisherWindow(PublisherSettings current, IReadOnlyList<string> authorities, (string Programs, string Configuration) places)
        : base("PublisherTitle")
    {
        var page = new Page("Publisher");
        page.AddField(nameof(PublisherSettings.PublisherAccount), _account).Text = current.PublisherAccount;
        page.AddField(nameof(PublisherSettings.Authority), _authority, "PublisherAuthority").Items.AddRange([.. authorities]);
        _authority.Text = current.Authority.Length == 0 && authorities is [var only] ? only : current.Authority;
        page.AddPlaces(places.Programs, places.Configuration);
        page.AddField(nameof(PublisherSettings.PublisherLogs), _logs).Text = current.PublisherLogs;
        Build(page);
    }

    protected override IReadOnlyList<InstallationStep> Steps { get; } =
    [
        InstallationStep.Stop, InstallationStep.Folders, InstallationStep.Configuration, InstallationStep.Services, InstallationStep.Start,
    ];

    /// <summary>Gives the settings as they are in the window.</summary>
    internal PublisherSettings Collect() => new()
    {
        PublisherAccount = _account.Text.Trim(),
        Authority = _authority.Text.Trim(),
        PublisherLogs = _logs.Text.Trim(),
    };

    protected override IReadOnlyList<Problem>? Problems() => _installation?.Check(Collect());

    protected override Func<IReadOnlyList<Finding>> Checks()
    {
        var settings = Collect();
        return () => PublisherInstallation.RunChecks(settings);
    }

    protected override Func<Task> Installation(string programs, IProgress<InstallationStep> progress)
    {
        var settings = Collect();
        return () => _installation!.ApplyAsync(settings, programs, progress, CancellationToken.None);
    }

    protected override (string Text, string? Address) Farewell() => (Texts.Get("PublisherDone"), null);
}

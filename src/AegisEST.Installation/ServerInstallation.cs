//===============================================================================================================
// Name        : ServerInstallation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Prepares Windows for the EST server.
// Description : Finds the current installation, then applies the settings of the assistant, step by step. Each step can
//               be done again: after a failure, the administrator corrects the cause and starts again.
//===============================================================================================================

using System.Net;
using System.Runtime.Versioning;

namespace AegisEST.Installation;

/// <summary>Installation of the EST server on this computer.</summary>
[SupportedOSPlatform("windows")]
public sealed class ServerInstallation
{
    /// <summary>Steps of the installation.</summary>
    public static IReadOnlyList<InstallationStep> Steps { get; } =
    [
        InstallationStep.Stop, InstallationStep.Folders, InstallationStep.Configuration, InstallationStep.Keys,
        InstallationStep.Services, InstallationStep.Firewall, InstallationStep.Shortcut, InstallationStep.Trust, InstallationStep.Start,
    ];

    private const string Control = "AegisEST.Service";
    private const string Gateway = "AegisEST.Gateway";

    // The MSI removes the rules with these names.
    private const string GatewayRule = "AegisEST EST";
    private const string WebRule = "AegisEST Web";

    private readonly string _folder;
    private readonly ServerConfiguration _configuration;

    private ServerInstallation(string folder, ServerConfiguration configuration, bool exists)
    {
        _folder = folder;
        _configuration = configuration;
        Exists = exists;
        Settings = configuration.Read(folder) with
        {
            GatewayNetworks = WindowsFirewall.Networks(GatewayRule) ?? "",
            WebNetworks = WindowsFirewall.Networks(WebRule) ?? "",
            DesktopShortcut = WebShortcut.Read(),
            WindowsSignIn = IntranetZone.Read(),
        };
    }

    /// <summary>
    /// Whether a configuration exists already. Its folders cannot be changed here, because the database would not follow.
    /// </summary>
    public bool Exists { get; }

    /// <summary>Folder of the configuration files.</summary>
    public string Folder => _folder;

    /// <summary>Settings in use, or the usual ones.</summary>
    public ServerSettings Settings { get; }

    /// <summary>Whether each certificate is in files, and can stay there.</summary>
    public (bool Gateway, bool Web) KeepsFiles => _configuration.KeepsFiles;

    /// <summary>Finds the current installation, even if its files are in another folder.</summary>
    /// <param name="folder">Folder of the configuration files.</param>
    /// <exception cref="InvalidDataException">A configuration file is not valid.</exception>
    public static ServerInstallation Find(string folder = ServerSettings.DefaultFolder)
    {
        var control = InstallationRun.ReadConfiguration(Control, folder, "control.json");
        var gateway = InstallationRun.ReadConfiguration(Gateway, folder, "gateway.json");
        return new(folder, ServerConfiguration.Parse(control, gateway), control is not null || gateway is not null);
    }

    /// <summary>Checks the settings, with what this server already has.</summary>
    public IReadOnlyList<Problem> Check(ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return
        [
            .. settings.Check(KeepsFiles),
            .. Exists ? CheckFixed(settings) : [],
            .. Rules.CheckContent(nameof(ServerSettings.Database), settings.DataFolder, Settings.DataFolder),
            .. Rules.CheckContent(nameof(ServerSettings.ControlLogs), settings.ControlLogs, Settings.ControlLogs),
            .. Rules.CheckContent(nameof(ServerSettings.GatewayLogs), settings.GatewayLogs, Settings.GatewayLogs),
        ];
    }

    /// <summary>Lists the steps that have something to change, without changing anything.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="programs">Folder that holds the folders <c>control</c> and <c>gateway</c>.</param>
    /// <returns>Nothing if this server already has these settings, and its services run.</returns>
    /// <exception cref="InstallationException">The key of a certificate cannot be used.</exception>
    public IReadOnlyList<InstallationStep> Pending(ServerSettings settings, string programs) =>
        Pending(settings, Path.Combine(programs, "control"), Path.Combine(programs, "gateway"));

    /// <summary>Does the same with the folder of each program.</summary>
    internal IReadOnlyList<InstallationStep> Pending(ServerSettings settings, string control, string gateway)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var (controlFile, gatewayFile) = (Path.Combine(_folder, "control.json"), Path.Combine(_folder, "gateway.json"));
        var (controlProgram, gatewayProgram) = (Path.Combine(control, Control + ".exe"), Path.Combine(gateway, Gateway + ".exe"));
        var controlAccount = WindowsRights.Resolve(settings.ControlAccount);
        var gatewayAccount = WindowsRights.Resolve(settings.GatewayAccount);
        var (controlContent, gatewayContent) = _configuration.Write(settings);

        // The right to log on as a service is not read: a running service proves it, and a group policy can manage it.
        return InstallationRun.Complete(
            [
                (InstallationStep.Folders, !WindowsRights.IsClosed(_folder) || !WindowsRights.IsClosed(settings.DataFolder, controlAccount)
                    || !WindowsRights.IsClosed(settings.ControlLogs, controlAccount) || !WindowsRights.IsClosed(settings.GatewayLogs, gatewayAccount)),
                (InstallationStep.Configuration, !JsonFile.Says(controlFile, controlContent) || !JsonFile.Says(gatewayFile, gatewayContent)
                    || !WindowsRights.IsReadOnlyFor(controlFile, controlAccount) || !WindowsRights.IsReadOnlyFor(gatewayFile, gatewayAccount)),
                (InstallationStep.Keys, !IsAllowed(settings.WebCertificate, controlAccount) || !IsAllowed(settings.GatewayCertificate, gatewayAccount)),
                (InstallationStep.Services,
                    !WindowsServices.IsInstalled(Control, InstallationRun.Command(controlProgram, controlFile), settings.ControlAccount)
                    || !WindowsServices.IsInstalled(Gateway, InstallationRun.Command(gatewayProgram, gatewayFile), settings.GatewayAccount)
                    || !WindowsServices.RestartsAfterFailure(Control) || !WindowsServices.MayRestart(Gateway, controlAccount)),
                (InstallationStep.Firewall,
                    !WindowsFirewall.IsAllowed(GatewayRule, gatewayProgram, IPEndPoint.Parse(settings.GatewayListen).Port, settings.GatewayNetworks)
                    || !WindowsFirewall.IsAllowed(WebRule, controlProgram, IPEndPoint.Parse(settings.WebListen).Port, settings.WebNetworks)),
                (InstallationStep.Shortcut, WebShortcut.Read() != settings.DesktopShortcut),
                (InstallationStep.Trust, IntranetZone.Read() != settings.WindowsSignIn),
            ],
            WindowsServices.IsRunning(Control), WindowsServices.IsRunning(Gateway));

        static bool IsAllowed(string thumbprint, System.Security.Principal.SecurityIdentifier account)
        {
            try
            {
                return thumbprint.Length == 0 || WindowsRights.IsKeyAllowed(thumbprint, account);
            }
            catch (Exception e) when (e is InvalidDataException or System.Security.Cryptography.CryptographicException)
            {
                throw new InstallationException(InstallationStep.Keys, e);
            }
        }
    }

    /// <summary>Applies the settings.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="programs">Folder that holds the folders <c>control</c> and <c>gateway</c>.</param>
    /// <param name="progress">Receives each step when it begins.</param>
    /// <param name="cancellationToken">Stops the wait for the services.</param>
    /// <exception cref="InstallationException">A step failed.</exception>
    public Task ApplyAsync(
        ServerSettings settings, string programs, IProgress<InstallationStep> progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(progress);
        return Check(settings).Count == 0
            ? ApplyAsync(settings, Path.Combine(programs, "control"), Path.Combine(programs, "gateway"), progress, cancellationToken)
            : throw new ArgumentException("The settings have a problem.", nameof(settings));
    }

    /// <summary>The database and the logs would not follow a change of their folders.</summary>
    private IEnumerable<Problem> CheckFixed(ServerSettings settings)
    {
        (string Setting, string New, string Current)[] folders =
        [
            (nameof(ServerSettings.Database), settings.Database, Settings.Database),
            (nameof(ServerSettings.ControlLogs), settings.ControlLogs, Settings.ControlLogs),
            (nameof(ServerSettings.GatewayLogs), settings.GatewayLogs, Settings.GatewayLogs),
        ];
        foreach (var (setting, path, current) in folders)
        {
            if (!path.TrimEnd('\\').Equals(current.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                yield return new(setting, "FixedFolder", current);
            }
        }
    }

    /// <summary>Applies the settings, with the folder of each program.</summary>
    internal async Task ApplyAsync(
        ServerSettings settings, string control, string gateway, IProgress<InstallationStep> progress,
        CancellationToken cancellationToken)
    {
        var controlFile = Path.Combine(_folder, "control.json");
        var gatewayFile = Path.Combine(_folder, "gateway.json");
        var controlProgram = Path.Combine(control, Control + ".exe");
        var gatewayProgram = Path.Combine(gateway, Gateway + ".exe");
        await InstallationRun.RunAsync(progress, async begin =>
        {
            // Resolved before the services stop: a wrong name then changes nothing.
            var controlAccount = WindowsRights.Resolve(settings.ControlAccount);
            var gatewayAccount = WindowsRights.Resolve(settings.GatewayAccount);

            begin(InstallationStep.Stop);
            WindowsServices.Stop(Gateway);
            WindowsServices.Stop(Control);

            begin(InstallationStep.Folders);
            WindowsRights.CloseFolder(_folder);
            WindowsRights.CloseFolder(settings.DataFolder, controlAccount);
            WindowsRights.CloseFolder(settings.ControlLogs, controlAccount);
            WindowsRights.CloseFolder(settings.GatewayLogs, gatewayAccount);

            begin(InstallationStep.Configuration);
            var (controlContent, gatewayContent) = _configuration.Write(settings);
            WindowsRights.WriteFile(controlFile, controlContent, controlAccount);
            WindowsRights.WriteFile(gatewayFile, gatewayContent, gatewayAccount);

            begin(InstallationStep.Keys);
            if (settings.WebCertificate.Length > 0)
            {
                WindowsRights.AllowKey(settings.WebCertificate, controlAccount);
            }

            if (settings.GatewayCertificate.Length > 0)
            {
                WindowsRights.AllowKey(settings.GatewayCertificate, gatewayAccount);
            }

            begin(InstallationStep.Services);
            WindowsServices.AllowLogOn(controlAccount);
            WindowsServices.AllowLogOn(gatewayAccount);
            WindowsServices.Install(
                Control, "AegisEST: database, decisions and web interface.", InstallationRun.Command(controlProgram, controlFile), settings.ControlAccount);
            WindowsServices.Install(
                Gateway, "AegisEST: receives the requests of the devices over EST.", InstallationRun.Command(gatewayProgram, gatewayFile), settings.GatewayAccount);

            // For the restart buttons of the web interface.
            WindowsServices.RestartAfterFailure(Control);
            WindowsServices.AllowRestart(Gateway, controlAccount);

            begin(InstallationStep.Firewall);
            WindowsFirewall.Allow(
                GatewayRule, gatewayProgram, IPEndPoint.Parse(settings.GatewayListen).Port, Rules.SplitNetworks(settings.GatewayNetworks));
            WindowsFirewall.Allow(
                WebRule, controlProgram, IPEndPoint.Parse(settings.WebListen).Port, Rules.SplitNetworks(settings.WebNetworks));

            begin(InstallationStep.Shortcut);
            WebShortcut.Write(settings.DesktopShortcut, Path.Combine(Path.GetDirectoryName(control)!, "setup", "AegisEST.Setup.exe"));

            begin(InstallationStep.Trust);
            IntranetZone.Write(settings.WindowsSignIn);

            begin(InstallationStep.Start);
            await WindowsServices.StartAsync(Control, cancellationToken).ConfigureAwait(false);
            await WindowsServices.StartAsync(Gateway, cancellationToken).ConfigureAwait(false);
        }).ConfigureAwait(false);
    }
}

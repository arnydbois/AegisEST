//===============================================================================================================
// Name        : ServerInstallation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Prepares Windows for the EST server.
// Description : Finds the current installation, then applies the settings of the assistant, step by step. Each step can
//               be done again: after a failure, the administrator corrects the cause and starts again.
//===============================================================================================================

using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace AegisEST.Installation;

/// <summary>Steps of the installation, in their order.</summary>
public enum InstallationStep
{
    /// <summary>Stops the services.</summary>
    Stop,

    /// <summary>Creates the folders and closes them.</summary>
    Folders,

    /// <summary>Writes the configuration files.</summary>
    Configuration,

    /// <summary>Gives access to the private keys.</summary>
    Keys,

    /// <summary>Creates or changes the services.</summary>
    Services,

    /// <summary>Opens the ports.</summary>
    Firewall,

    /// <summary>Starts the services.</summary>
    Start,
}

/// <summary>A step failed. The message is for the administrator.</summary>
/// <param name="step">Step.</param>
/// <param name="cause">Cause.</param>
public sealed class InstallationException(InstallationStep step, Exception cause) : Exception(cause?.Message, cause)
{
    /// <summary>Step that failed.</summary>
    public InstallationStep Step { get; } = step;
}

/// <summary>Installation of the EST server on this computer.</summary>
[SupportedOSPlatform("windows")]
public sealed class ServerInstallation
{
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
        Settings = configuration.Read() with
        {
            GatewayNetworks = WindowsFirewall.Networks(GatewayRule) ?? "",
            WebNetworks = WindowsFirewall.Networks(WebRule) ?? "",
        };
    }

    /// <summary>
    /// Whether a configuration exists already. Its folders cannot be changed here, because the database would not follow.
    /// </summary>
    public bool Exists { get; }

    /// <summary>Settings in use, or the usual ones.</summary>
    public ServerSettings Settings { get; }

    /// <summary>Whether each certificate is in files, and can stay there.</summary>
    public (bool Gateway, bool Web) KeepsFiles => _configuration.KeepsFiles;

    /// <summary>Finds the current installation, even if its files are in another folder.</summary>
    /// <param name="folder">Folder of the configuration files.</param>
    /// <exception cref="InvalidDataException">A configuration file is not valid.</exception>
    public static ServerInstallation Find(string folder = ServerSettings.DefaultFolder)
    {
        var control = ReadFile(Control, "control.json");
        var gateway = ReadFile(Gateway, "gateway.json");
        return new(folder, ServerConfiguration.Parse(control, gateway), control is not null || gateway is not null);

        string? ReadFile(string service, string name)
        {
            // The services tell where their files are. Without them, those of a previous installation can be left.
            string?[] places = [WindowsServices.Find(service)?.ConfigurationFile, Path.Combine(folder, name)];
            return places.FirstOrDefault(File.Exists) is { } found ? File.ReadAllText(found) : null;
        }
    }

    /// <summary>Checks the settings, with what this server already has.</summary>
    public IReadOnlyList<Problem> Check(ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var problems = settings.Check(KeepsFiles).ToList();
        foreach (var (name, path, current) in new[]
        {
            (nameof(ServerSettings.Database), settings.DataFolder, Settings.DataFolder),
            (nameof(ServerSettings.ControlLogs), settings.ControlLogs, Settings.ControlLogs),
            (nameof(ServerSettings.GatewayLogs), settings.GatewayLogs, Settings.GatewayLogs),
        })
        {
            // The rights of the folder will change, which must not touch the files of another program.
            if (!path.Equals(current, StringComparison.OrdinalIgnoreCase) && Directory.Exists(path)
                && Directory.EnumerateFileSystemEntries(path).Any())
            {
                problems.Add(new(name, "UsedFolder", path));
            }
        }

        return problems;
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

    /// <summary>Applies the settings, with the folder of each program.</summary>
    internal async Task ApplyAsync(
        ServerSettings settings, string control, string gateway, IProgress<InstallationStep> progress,
        CancellationToken cancellationToken)
    {
        var controlFile = Path.Combine(_folder, "control.json");
        var gatewayFile = Path.Combine(_folder, "gateway.json");
        var controlProgram = Path.Combine(control, Control + ".exe");
        var gatewayProgram = Path.Combine(gateway, Gateway + ".exe");
        var step = InstallationStep.Stop;
        try
        {
            // Resolved before the services stop: a wrong name then changes nothing.
            var controlAccount = WindowsRights.Resolve(settings.ControlAccount);
            var gatewayAccount = WindowsRights.Resolve(settings.GatewayAccount);

            Begin(InstallationStep.Stop);
            WindowsServices.Stop(Gateway);
            WindowsServices.Stop(Control);

            Begin(InstallationStep.Folders);
            WindowsRights.CloseFolder(_folder);
            WindowsRights.CloseFolder(settings.DataFolder, controlAccount);
            WindowsRights.CloseFolder(settings.ControlLogs, controlAccount);
            WindowsRights.CloseFolder(settings.GatewayLogs, gatewayAccount);

            Begin(InstallationStep.Configuration);
            var (controlContent, gatewayContent) = _configuration.Write(settings);
            WindowsRights.WriteFile(controlFile, controlContent, controlAccount);
            WindowsRights.WriteFile(gatewayFile, gatewayContent, gatewayAccount);

            Begin(InstallationStep.Keys);
            if (settings.WebCertificate.Length > 0)
            {
                WindowsRights.AllowKey(settings.WebCertificate, controlAccount);
            }

            if (settings.GatewayCertificate.Length > 0)
            {
                WindowsRights.AllowKey(settings.GatewayCertificate, gatewayAccount);
            }

            Begin(InstallationStep.Services);
            WindowsServices.AllowLogOn(controlAccount);
            WindowsServices.AllowLogOn(gatewayAccount);
            WindowsServices.Install(
                Control, "AegisEST: database, decisions and web interface.", Command(controlProgram, controlFile), settings.ControlAccount);
            WindowsServices.Install(
                Gateway, "AegisEST: receives the requests of the devices over EST.", Command(gatewayProgram, gatewayFile), settings.GatewayAccount);

            // For the restart buttons of the web interface.
            WindowsServices.RestartAfterFailure(Control);
            WindowsServices.AllowRestart(Gateway, controlAccount);

            Begin(InstallationStep.Firewall);
            WindowsFirewall.Allow(
                GatewayRule, gatewayProgram, IPEndPoint.Parse(settings.GatewayListen).Port, ServerSettings.SplitNetworks(settings.GatewayNetworks));
            WindowsFirewall.Allow(
                WebRule, controlProgram, IPEndPoint.Parse(settings.WebListen).Port, ServerSettings.SplitNetworks(settings.WebNetworks));

            Begin(InstallationStep.Start);
            await WindowsServices.StartAsync(Control, cancellationToken).ConfigureAwait(false);
            await WindowsServices.StartAsync(Gateway, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is Win32Exception or COMException or IOException or UnauthorizedAccessException
            or InvalidDataException or InvalidOperationException or CryptographicException or System.ServiceProcess.TimeoutException)
        {
            // The message about a service only names it. Windows gives the reason below.
            throw new InstallationException(step, e is InvalidOperationException { InnerException: Win32Exception inner } ? inner : e);
        }

        void Begin(InstallationStep next)
        {
            step = next;
            progress.Report(next);
        }

        // The quotes matter: without them, Windows would first look for C:\Program.exe.
        static string Command(string program, string file) => $"\"{program}\" --config \"{file}\"";
    }
}

//===============================================================================================================
// Name        : InstallationRun.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What the installation of both roles has in common.
// Description : Steps, report of a failure with its step, and configuration file of a service.
//===============================================================================================================

using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace AegisEST.Installation;

/// <summary>Steps of an installation or of the preparation of the domain, in their order. Each assistant has some of them.</summary>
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

    /// <summary>Creates or removes the shortcut to the web interface.</summary>
    Shortcut,

    /// <summary>Lets the browsers of this server give the Windows session to the web interface.</summary>
    Trust,

    /// <summary>Starts the services.</summary>
    Start,

    /// <summary>Creates the gMSAs in the domain.</summary>
    Accounts,

    /// <summary>Gives its Kerberos name to the account of the control program.</summary>
    Principal,

    /// <summary>Creates the access groups.</summary>
    Groups,

    /// <summary>Creates the DNS name.</summary>
    Address,
}

/// <summary>A step failed. The message is for the administrator.</summary>
/// <param name="step">Step.</param>
/// <param name="cause">Cause.</param>
public sealed class InstallationException(InstallationStep step, Exception cause) : Exception(cause?.Message, cause)
{
    /// <summary>Step that failed.</summary>
    public InstallationStep Step { get; } = step;
}

/// <summary>Runs the steps of an installation.</summary>
internal static class InstallationRun
{
    /// <summary>Runs the steps, and tells which one failed.</summary>
    /// <param name="progress">Receives each step when it begins.</param>
    /// <param name="run">Work, which names each step when it begins.</param>
    /// <exception cref="InstallationException">A step failed.</exception>
    public static async Task RunAsync(IProgress<InstallationStep> progress, Func<Action<InstallationStep>, Task> run)
    {
        var step = InstallationStep.Stop;
        try
        {
            await run(next =>
            {
                step = next;
                progress.Report(next);
            }).ConfigureAwait(false);
        }
        catch (Exception e) when (e is Win32Exception or COMException or IOException or UnauthorizedAccessException
            or InvalidDataException or InvalidOperationException or CryptographicException or System.ServiceProcess.TimeoutException
            or DirectoryException)
        {
            // The message about a service only names it. Windows gives the reason below.
            throw new InstallationException(step, e is InvalidOperationException { InnerException: Win32Exception inner } ? inner : e);
        }
    }

    /// <summary>
    /// Reads the configuration of a service, wherever it is. Without the service, the file of a previous installation can
    /// be left in the usual place, or on the disk of Windows if the programs have moved to another one.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static string? ReadConfiguration(string service, string folder, string file)
    {
        string?[] places =
        [
            WindowsServices.Find(service)?.ConfigurationFile,
            Path.Combine(folder, file),
            Path.Combine(ServerSettings.DefaultFolder, file),
        ];
        return places.FirstOrDefault(File.Exists) is { } found ? File.ReadAllText(found) : null;
    }

    /// <summary>Completes the steps that are needed with the stop and the start of the services, in their order.</summary>
    /// <param name="steps">Steps, each with whether it has something to change.</param>
    /// <param name="running">Whether each service runs.</param>
    public static IReadOnlyList<InstallationStep> Complete(
        IEnumerable<(InstallationStep Step, bool Needed)> steps, params bool[] running)
    {
        var needed = steps.Where(s => s.Needed).Select(s => s.Step).ToList();
        return needed.Count == 0
            ? running.All(r => r) ? [] : [InstallationStep.Start]
            : [.. running.Any(r => r) ? [InstallationStep.Stop] : Array.Empty<InstallationStep>(), .. needed, InstallationStep.Start];
    }

    /// <summary>
    /// Command of a service. The quotes matter: without them, Windows would first look for <c>C:\Program.exe</c>.
    /// </summary>
    public static string Command(string program, string file) => $"\"{program}\" --config \"{file}\"";
}

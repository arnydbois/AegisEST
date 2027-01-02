//===============================================================================================================
// Name        : Unattended.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Installation without a window and without a question, for a deployment tool.
// Description : Does the same work as the assistants, with the settings of a file. It checks everything, changes nothing
//               if the settings are already in place, and always tells its result with a report and an exit code.
// Usage       : AegisEST.Setup --unattended <settings> --report <file> [--check] [--strict] [--language <culture>]
//===============================================================================================================

using System.Globalization;
using System.Runtime.Versioning;

namespace AegisEST.Installation;

/// <summary>Work of a role, with the settings of the file.</summary>
/// <param name="Check">Checks the settings alone.</param>
/// <param name="Verify">Checks what the other administrators had to prepare.</param>
/// <param name="Pending">Lists the steps that have something to change, from the results of the checks.</param>
/// <param name="Apply">Applies the settings.</param>
internal sealed record UnattendedWork(
    Func<IReadOnlyList<Problem>> Check,
    Func<IReadOnlyList<Finding>> Verify,
    Func<IReadOnlyList<Finding>, IReadOnlyList<InstallationStep>> Pending,
    Func<IProgress<InstallationStep>, Task> Apply);

/// <summary>Installs a role with the settings of a file.</summary>
public static class Unattended
{
    /// <summary>Option that chooses this way to install.</summary>
    public const string Option = "--unattended";

    private const string Usage =
        "AegisEST.Setup --unattended <settings.json> --report <report.json> [--check] [--strict] [--language <culture>]";

    /// <summary>Runs the command.</summary>
    /// <param name="arguments">Arguments of the program, which begin with <see cref="Option"/>.</param>
    /// <param name="programs">Folder that holds the folder of each program.</param>
    /// <param name="error">Receives what cannot be in the report.</param>
    /// <returns>Exit code.</returns>
    public static Task<int> RunAsync(IReadOnlyList<string> arguments, string programs, TextWriter error) =>
        RunAsync(arguments, error, file => Find(file, programs));

    /// <summary>Does the same with another work.</summary>
    internal static async Task<int> RunAsync(IReadOnlyList<string> arguments, TextWriter error, Func<SettingsFile, UnattendedWork?> find)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(error);
        if (Options.Read(arguments) is not { } options)
        {
            await error.WriteLineAsync(Usage).ConfigureAwait(false);
            return (int)UnattendedResult.SettingsRefused;
        }

        // The language of the server does not change the report, unless a language is asked for.
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = options.Language;
        var report = new UnattendedReport { Check = options.Check };
        try
        {
            // Without a result yet: the report of a previous run must not be taken for this one.
            report.Write(options.Report);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            await error.WriteLineAsync(e.Message).ConfigureAwait(false);
            return (int)UnattendedResult.SettingsRefused;
        }

        report = await RunAsync(options, report, find).ConfigureAwait(false);
        report.Write(options.Report);
        return (int)report.Result!;
    }

    private static async Task<UnattendedReport> RunAsync(Options options, UnattendedReport report, Func<SettingsFile, UnattendedWork?> find)
    {
        var steps = new Steps();
        try
        {
            var file = SettingsFile.Open(options.Settings);
            report = report with { Role = file.Role };
            UnattendedWork? work;
            try
            {
                work = file.IsReadable ? find(file) : null;
            }
            catch (InvalidDataException e)
            {
                // Nothing is replaced while the current configuration cannot be read.
                return Refuse(new Finding(FindingLevel.Error, "UnreadableConfiguration", e.Message));
            }

            // A value of the wrong type keeps the current one, which must not be reported a second time.
            var problems = (work is null && file.IsReadable ? [new("Role", "BadRole")] : file.Problems)
                .Concat(work?.Check() ?? []).DistinctBy(p => (p.Setting, p.Setting.Length == 0 ? p.Text : p.Value)).ToList();
            if (problems.Count > 0)
            {
                return report with
                {
                    Result = UnattendedResult.SettingsRefused,
                    Problems = [.. problems.Select(UnattendedReport.ReportedProblem.Of)],
                };
            }

            var findings = work!.Verify();
            if (findings.Any(f => f.Level == FindingLevel.Error || (options.Strict && f.Level == FindingLevel.Warning)))
            {
                return Refuse([.. findings]);
            }

            var changes = work.Pending(findings);
            report = report with
            {
                Findings = [.. findings.Select(UnattendedReport.ReportedFinding.Of)],
                Changes = changes,
                Changed = changes.Count > 0,
            };
            if (changes.Count > 0 && !options.Check)
            {
                await work.Apply(steps).ConfigureAwait(false);
            }

            return report with { Result = UnattendedResult.Succeeded };
        }
        catch (InstallationException e)
        {
            return Fail(UnattendedResult.StepFailed, e.Step, e.Message);
        }
#pragma warning disable CA1031 // The tool that started the program needs a report whatever happens.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return Fail(UnattendedResult.UnexpectedError, null, $"{e.GetType().Name}: {e.Message}");
        }

        UnattendedReport Refuse(params Finding[] findings) => report with
        {
            Result = UnattendedResult.PrerequisiteMissing,
            Findings = [.. findings.Select(UnattendedReport.ReportedFinding.Of)],
        };

        // The steps before the failure are done, and the one that failed may be partly done.
        UnattendedReport Fail(UnattendedResult result, InstallationStep? step, string message) => report with
        {
            Result = result,
            Changed = steps.Begun,
            Failure = new(step, message),
        };
    }

    /// <summary>Finds the work of the role, or gives <see langword="null"/> if the role is unknown.</summary>
    private static UnattendedWork? Find(SettingsFile file, string programs) => file.Role switch
    {
        "domain" => Domain(file, DomainPreparation.Check, DomainPreparation.ApplyAsync),
        "server" when OperatingSystem.IsWindows() => Server(file, programs),
        "publisher" when OperatingSystem.IsWindows() => Publisher(file, programs),
        "server" or "publisher" => throw new PlatformNotSupportedException(),
        _ => null,
    };

    [SupportedOSPlatform("windows")]
    private static UnattendedWork Server(SettingsFile file, string programs)
    {
        var installation = ServerInstallation.Find(ServerSettings.FolderFor(programs));
        var (settings, name) = file.Server(installation.Settings);
        return new(
            () =>
            [
                .. installation.Check(settings),
                // Without this name, neither the DNS nor Kerberos can be checked, and nobody would know. With an option that holds it, the settings already check it.
                .. Rules.HostName().IsMatch(name) || settings.DesktopShortcut.Length + settings.WindowsSignIn.Length > 0 ? Array.Empty<Problem>() : [new(nameof(DomainSettings.WebName), "BadHostName")],
            ],
            () => Programs(programs, @"control\AegisEST.Service.exe", @"gateway\AegisEST.Gateway.exe") is { Count: > 0 } missing
                ? missing : ServerChecks.Run(settings, name, installation.Exists ? installation.Settings : null),
            _ => installation.Pending(settings, programs),
            progress => installation.ApplyAsync(settings, programs, progress, CancellationToken.None));
    }

    [SupportedOSPlatform("windows")]
    private static UnattendedWork Publisher(SettingsFile file, string programs)
    {
        var installation = PublisherInstallation.Find(ServerSettings.FolderFor(programs));
        var settings = file.Publisher(installation.Settings);
        return new(
            () => installation.Check(settings),
            () => Programs(programs, @"publisher\AegisEST.CrlPublisher.exe") is { Count: > 0 } missing
                ? missing : PublisherInstallation.RunChecks(settings),
            _ => installation.Pending(settings, programs),
            progress => installation.ApplyAsync(settings, programs, progress, CancellationToken.None));
    }

    /// <summary>Work on the domain, whose checks already tell what will be created.</summary>
    internal static UnattendedWork Domain(
        SettingsFile file, Func<DomainSettings, IReadOnlyList<Finding>> check, Func<DomainSettings, IProgress<InstallationStep>, Task> apply)
    {
        var settings = file.Domain(new());
        return new(
            settings.Check,
            () => check(settings),
            findings => [.. findings.Where(f => f.Level == FindingLevel.Planned).Select(f => f.Step).OfType<InstallationStep>().Distinct().Order()],
            progress => apply(settings, progress));
    }

    private static List<Finding> Programs(string folder, params string[] programs) =>
        [.. programs.Select(p => Path.Combine(folder, p)).Where(p => !File.Exists(p)).Select(p => new Finding(FindingLevel.Error, "MissingProgram", p))];

    /// <summary>Notes whether a step began.</summary>
    private sealed class Steps : IProgress<InstallationStep>
    {
        public bool Begun { get; private set; }

        public void Report(InstallationStep value) => Begun = true;
    }

    /// <summary>Options of the command.</summary>
    private sealed record Options(string Settings, string Report, bool Check, bool Strict, CultureInfo Language)
    {
        /// <summary>Reads the arguments, or gives <see langword="null"/> if one is missing or unknown.</summary>
        public static Options? Read(IReadOnlyList<string> arguments)
        {
            string? settings = null, report = null, language = null;
            bool check = false, strict = false;
            for (var i = 0; i < arguments.Count; i++)
            {
                switch (arguments[i])
                {
                    case "--check":
                        check = true;
                        break;
                    case "--strict":
                        strict = true;
                        break;
                    case Option when settings is null && i + 1 < arguments.Count:
                        settings = arguments[++i];
                        break;
                    case "--report" when report is null && i + 1 < arguments.Count:
                        report = arguments[++i];
                        break;
                    case "--language" when language is null && i + 1 < arguments.Count:
                        language = arguments[++i];
                        break;
                    default:
                        return null;
                }
            }

            try
            {
                return settings is null || report is null ? null
                    : new(settings, report, check, strict, CultureInfo.GetCultureInfo(language ?? "en-US"));
            }
            catch (CultureNotFoundException)
            {
                return null;
            }
        }
    }
}

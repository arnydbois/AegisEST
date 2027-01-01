//===============================================================================================================
// Name        : UnattendedReport.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Result of an installation without a window, for the tool that started it.
// Description : The numbers of the results are the exit codes of the program. They and the names of the report are
//               documented, and never change their meaning: another program reads them.
//===============================================================================================================

using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisEST.Installation;

/// <summary>Result, and exit code.</summary>
public enum UnattendedResult
{
    /// <summary>The settings are in place, or could be with a check alone.</summary>
    Succeeded = 0,

    /// <summary>Something that was not planned, which is probably a defect.</summary>
    UnexpectedError = 1,

    /// <summary>The command or a setting is wrong. Nothing was changed.</summary>
    SettingsRefused = 2,

    /// <summary>Something must be prepared first. Nothing was changed.</summary>
    PrerequisiteMissing = 3,

    /// <summary>A step failed. Start again once its cause is corrected.</summary>
    StepFailed = 4,
}

/// <summary>Content of the report.</summary>
internal sealed record UnattendedReport
{
    private static readonly JsonSerializerOptions Writing = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>Form of the report. It grows if a name is removed or changes its meaning.</summary>
    public int Format { get; } = 1;

    /// <summary>Role of the settings file.</summary>
    public string Role { get; init; } = "";

    /// <summary>Whether nothing could be changed.</summary>
    public bool Check { get; init; }

    /// <summary>Result, or <see langword="null"/> while the work is not finished.</summary>
    public UnattendedResult? Result { get; init; }

    /// <summary>Exit code of the program.</summary>
    public int? ExitCode => (int?)Result;

    /// <summary>Whether something was changed. With a check alone, whether something would be.</summary>
    public bool Changed { get; init; }

    /// <summary>Steps that had something to change.</summary>
    public IReadOnlyList<InstallationStep> Changes { get; init; } = [];

    /// <summary>Settings that were refused.</summary>
    public IReadOnlyList<ReportedProblem> Problems { get; init; } = [];

    /// <summary>Results of the checks, warnings included.</summary>
    public IReadOnlyList<ReportedFinding> Findings { get; init; } = [];

    /// <summary>Why the work stopped.</summary>
    public ReportedFailure? Failure { get; init; }

    /// <summary>Writes the report in place of the previous one.</summary>
    public void Write(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Writing) + Environment.NewLine);

    /// <summary>A setting that was refused.</summary>
    internal sealed record ReportedProblem(string Setting, string Code, string Value, string Message)
    {
        public static ReportedProblem Of(Problem problem) =>
            // An unknown name is shown as it is written in the file: its capitals can be the mistake.
            new(problem.Text == "UnknownSetting" ? problem.Setting : SettingsFile.NameOf(problem.Setting), problem.Text, problem.Value, Texts.Of(problem));
    }

    /// <summary>Result of a check.</summary>
    internal sealed record ReportedFinding(FindingLevel Level, string Code, IReadOnlyList<string> Values, string Message)
    {
        public static ReportedFinding Of(Finding finding) => new(
            finding.Level, finding.Text, [.. finding.Values.Select(Describe)], Texts.Of(finding));

        private static string Describe(object value) =>
            value is DateTime date ? date.ToString("O", CultureInfo.InvariantCulture) : Convert.ToString(value, CultureInfo.InvariantCulture) ?? "";
    }

    /// <summary>Failure of a step, or of something else if there is no step.</summary>
    internal sealed record ReportedFailure(InstallationStep? Step, string Message);
}

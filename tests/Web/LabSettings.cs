//===============================================================================================================
// Name        : LabSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Simulated settings of the control program.
// Description : Gives the settings in use, and refuses the new ones for the reason that the test chooses.
//===============================================================================================================

using AegisEST.API;

namespace AegisEST.Tests.Web;

/// <summary>Settings of a control program that does not exist.</summary>
internal sealed class LabSettings : IProgramSettings
{
    /// <summary>Why the next trials fail, or nothing.</summary>
    public string? Failure { get; set; }

    public CrlSettings Crls { get; } = new([Site.CrlAddress], []);

    public SyslogSettings Syslog { get; } = new(null, null, null);

    public RetentionSettings Retention { get; } = new(365);

    public FileSettings File { get; } = new(
        @"D:\AegisEST\data\aegisest.db", null, "192.0.2.1:8444", @"pki.example.com\Example CA", @"EXAMPLE\est-gateway$",
        [new(Role.Reader, []), new(Role.Operator, [@"EXAMPLE\pki-operators"]), new(Role.Administrator, [@"EXAMPLE\pki-administrators"])]);

    public Task TryAsync(CrlSettings settings, CancellationToken cancellationToken) => TryAsync();

    public Task TryAsync(SyslogSettings settings, CancellationToken cancellationToken) => TryAsync();

    private Task TryAsync() => Failure is null ? Task.CompletedTask : throw new SettingTrialException(Failure);
}

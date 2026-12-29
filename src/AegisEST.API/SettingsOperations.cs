//===============================================================================================================
// Name        : SettingsOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Operations of the settings.
// Description : Shows the settings to everyone. An administrator changes some of them: the new value is tried, saved in
//               the database with an event of the audit log, and used at the next start of the control program.
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;

namespace AegisEST.API;

/// <summary>Reads and changes the settings of the control program.</summary>
/// <param name="store">Database.</param>
/// <param name="settings">Settings in use, or nothing when the API runs without the control program.</param>
/// <param name="clock">Clock.</param>
internal sealed class SettingsOperations(SqliteStore store, IProgramSettings? settings, TimeProvider clock)
{
    /// <summary>Adds the operations.</summary>
    public void Map(RouteGroupBuilder api)
    {
        api.MapGet("/settings", ReadAsync).WithName("readSettings").WithTags("Settings").ProducesProblem(404)
            .WithSummary("Gives the settings of the control program. Those that are pending wait for its next start.");
        Change<CrlSettings>(
            "/settings/crls", "changeCrls", "Changes the addresses of the CRLs, after having read and verified each one.",
            ChangeCrlsAsync);
        Change<SyslogSettings>(
            "/settings/syslog", "changeSyslog", "Changes the syslog server, after a connection to it.", ChangeSyslogAsync);
        Change<RetentionSettings>(
            "/settings/retention", "changeRetention", "Changes how long the events of the audit log are kept.",
            ChangeRetentionAsync);

        void Change<T>(string path, string name, string summary, Delegate change) => api.MapPut(path, change)
            .WithName(name).WithTags("Settings").RequireAuthorization(p => p.RequireRole(nameof(Role.Administrator)))
            .Produces(204).ProducesProblem(400).ProducesProblem(404).ProducesProblem(409).WithSummary(summary);
    }

    /// <summary>Gives each setting as it will be after the next start.</summary>
    private async Task<Results<Ok<SettingsView>, ProblemHttpResult>> ReadAsync(CancellationToken cancellationToken)
    {
        if (settings is null)
        {
            return Problems.FromStatus(404);
        }

        var (crls, syslog, retention) = await store.ChangeAsync(
            s => (s.FindSetting(SettingRules.Crls), s.FindSetting(SettingRules.Syslog), s.FindSetting(SettingRules.Retention)),
            cancellationToken).ConfigureAwait(false);
        return TypedResults.Ok(new SettingsView(
            Show(crls, settings.Crls, SettingRules.Check), Show(syslog, settings.Syslog, SettingRules.Check),
            Show(retention, settings.Retention, SettingRules.Check), settings.File));
    }

    /// <summary>Compares what is saved with what is in use.</summary>
    private static SettingView<T> Show<T>(string? saved, T inUse, Func<T, T> check)
    {
        if (saved is not null)
        {
            try
            {
                var value = SettingRules.Read(saved, check);
                return new(value, true, SettingRules.Write(value) != SettingRules.Write(inUse));
            }
            catch (InvalidDataException)
            {
                // The program ignores a damaged setting when it starts, and writes it in its log.
            }
        }

        return new(inUse, false, false);
    }

    /// <summary>Changes the CRLs.</summary>
    private Task<Results<NoContent, ProblemHttpResult>> ChangeCrlsAsync(
        CrlSettings request, HttpContext context, CancellationToken cancellationToken) => SaveAsync(
        SettingRules.Crls, request,
        r =>
        {
            // From the network, nobody may have the program read any file of the server. The files that the
            // configuration already gives can stay.
            var value = SettingRules.Check(r);
            return value.Complete.Concat(value.Delta).Except(settings!.Crls.Complete).Except(settings.Crls.Delta)
                .FirstOrDefault(a => !SettingRules.IsWeb(a)) is { } file
                    ? throw new InvalidDataException($"{file} is not an http:// or https:// address.")
                    : value;
        },
        v => settings!.TryAsync(v, cancellationToken),
        v => $"CRL: {string.Join(", ", v.Complete)}" + (v.Delta.Count == 0 ? "" : $"; delta CRL: {string.Join(", ", v.Delta)}"),
        context, cancellationToken);

    /// <summary>Changes the syslog server.</summary>
    private Task<Results<NoContent, ProblemHttpResult>> ChangeSyslogAsync(
        SyslogSettings request, HttpContext context, CancellationToken cancellationToken) => SaveAsync(
        SettingRules.Syslog, request, SettingRules.Check,
        v => v.Server is null ? Task.CompletedTask : settings!.TryAsync(v, cancellationToken),
        Describe, context, cancellationToken);

    /// <summary>Changes the retention of the audit log.</summary>
    private Task<Results<NoContent, ProblemHttpResult>> ChangeRetentionAsync(
        RetentionSettings request, HttpContext context, CancellationToken cancellationToken) => SaveAsync(
        SettingRules.Retention, request, SettingRules.Check, _ => Task.CompletedTask,
        v => v.Days is { } days ? $"audit log kept for {days} days" : "audit log kept for ever",
        context, cancellationToken);

    /// <summary>Checks a new value, tries it, then saves it together with the event that tells who changed it.</summary>
    private async Task<Results<NoContent, ProblemHttpResult>> SaveAsync<T>(
        string name, T request, Func<T, T> check, Func<T, Task> attempt, Func<T, string> describe,
        HttpContext context, CancellationToken cancellationToken)
    {
        if (settings is null)
        {
            return Problems.FromStatus(404);
        }

        T value;
        try
        {
            value = check(request);
            await attempt(value).ConfigureAwait(false);
        }
        catch (InvalidDataException e)
        {
            return Problems.Invalid(e.Message);
        }
        catch (SettingTrialException e)
        {
            return Problems.SettingNotWorking(e.Message);
        }

        await store.ChangeAsync(
            s =>
            {
                s.SaveSetting(name, SettingRules.Write(value));
                s.Record(new(clock.GetUtcNow(), Operations.Author(context), AuditAction.SettingsChanged, AuditResult.Success)
                {
                    Detail = describe(value),
                });
                return 0;
            },
            cancellationToken).ConfigureAwait(false);
        return TypedResults.NoContent();
    }

    /// <summary>Tells the audit log where its copy goes, and how the server is recognized.</summary>
    private static string Describe(SyslogSettings value) => value switch
    {
        { Server: null } => "syslog: none",
        { Fingerprint: { } fingerprint } => $"syslog: {value.Server}, recognized by {fingerprint}",
        { Authorities: { } pem } => $"syslog: {value.Server}, recognized by "
            + string.Join("; ", SettingRules.ReadAuthorities(pem).Select((X509Certificate2 c) => c.Subject)),
        _ => $"syslog: {value.Server}, recognized by the authorities of the system",
    };
}

/// <summary>Settings of the control program.</summary>
/// <param name="Crls">Addresses of the CRLs.</param>
/// <param name="Syslog">Syslog server.</param>
/// <param name="Retention">Retention of the audit log.</param>
/// <param name="File">What only the configuration file can change.</param>
public sealed record SettingsView(
    SettingView<CrlSettings> Crls, SettingView<SyslogSettings> Syslog, SettingView<RetentionSettings> Retention,
    FileSettings File);

/// <summary>A setting that can be changed.</summary>
/// <param name="Value">Value after the next start of the control program.</param>
/// <param name="FromWeb">Whether it was changed here. It then replaces that of the configuration file.</param>
/// <param name="Pending">Whether the control program must restart to use it.</param>
public sealed record SettingView<T>(T Value, bool FromWeb, bool Pending);

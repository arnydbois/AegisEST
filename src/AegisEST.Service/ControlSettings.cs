//===============================================================================================================
// Name        : ControlSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Settings of the control program, from its file and from the web interface.
// Description : When the program starts, the settings saved in the database replace those of the file. Then this shows
//               what is in use to the API, and tries the new values before they are saved.
//===============================================================================================================

using System.Net.Sockets;
using System.Security.Authentication;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.Revocation;
using AegisEST.Storage;
using Microsoft.Extensions.Logging;

namespace AegisEST.Service;

/// <summary>Settings in use.</summary>
/// <param name="file">Configuration file.</param>
/// <param name="used">Configuration in use, which <see cref="Merge"/> gave.</param>
/// <param name="administration">Configuration of the API.</param>
/// <param name="store">Database, which holds the accepted authorities.</param>
/// <param name="clock">Clock.</param>
/// <param name="sender">Syslog server in use, if there is one.</param>
internal sealed partial class ControlSettings(
    ControlOptions file, ControlOptions used, AdministrationOptions administration, SqliteStore store, TimeProvider clock,
    SyslogSender? sender) : IProgramSettings
{
    /// <inheritdoc/>
    public CrlSettings Crls { get; } = new(used.Crls, used.DeltaCrls);

    /// <inheritdoc/>
    public SyslogSettings Syslog { get; } = new(
        used.Syslog?.Server, sender?.Authorities?.ExportCertificatePems(), used.Syslog?.Fingerprint);

    /// <inheritdoc/>
    public RetentionSettings Retention { get; } = new(used.AuditRetentionDays);

    /// <inheritdoc/>
    public FileSettings File { get; } = new(
        file.Database, file.Logs?.Folder, administration.Listen, file.Authority?.Adcs, file.Channel.PeerAccount,
        [.. Enum.GetValues<Role>().Select(role => new AccessView(role,
        [
            .. administration.Roles.TryGetValue(role, out var accounts) ? accounts : [],
            .. administration.Clients.Where(c => c.Roles.Contains(role)).Select(c => c.Name),
        ]))]);

    /// <summary>Puts the settings saved in the database in place of those of the file.</summary>
    /// <returns>The configuration to use, and what to write in the log once there is one.</returns>
    /// <remarks>
    /// A setting that cannot be used is ignored: if it stopped the program, nobody could correct it from the web
    /// interface.
    /// </remarks>
    public static (ControlOptions Used, IReadOnlyList<Action<ILogger>> Messages) Merge(ControlOptions file, StorageSession session)
    {
        var used = file;
        var messages = new List<Action<ILogger>>();
        Replace<CrlSettings>(SettingRules.Crls, SettingRules.Check, v => used with { Crls = v.Complete, DeltaCrls = v.Delta });
        Replace<SyslogSettings>(SettingRules.Syslog, SettingRules.Check, v => used with { Syslog = Combine(file, v) });
        Replace<RetentionSettings>(
            SettingRules.Retention, SettingRules.Check, v => used with { AuditRetentionDays = v.Days });
        return (used, messages);

        void Replace<T>(string name, Func<T, T> check, Func<T, ControlOptions> change)
        {
            if (session.FindSetting(name) is not { } saved)
            {
                return;
            }

            try
            {
                used = change(SettingRules.Read(saved, check));
                messages.Add(logger => LogReplaced(logger, name));
            }
            catch (InvalidDataException e)
            {
                messages.Add(logger => LogIgnored(logger, name, e));
            }
        }
    }

    /// <inheritdoc/>
    public async Task TryAsync(CrlSettings settings, CancellationToken cancellationToken)
    {
        // Lists of its own, so that a refused address has no effect on the renewals.
        using var reader = new CrlReader();
        var lists = new RevocationLists(clock);
        var authorities = await store.ChangeAsync(s => s.ListAuthorities(), cancellationToken).ConfigureAwait(false);
        var complete = await Task.WhenAll(settings.Complete.Select(ReadAsync)).ConfigureAwait(false);
        var delta = await Task.WhenAll(settings.Delta.Select(ReadAsync)).ConfigureAwait(false);
        foreach (var (address, crl) in complete)
        {
            Verify(address, lists.Update(crl, authorities));
        }

        foreach (var (address, crl) in delta)
        {
            Verify(address, lists.UpdateDelta(crl, authorities, out _));
        }

        async Task<(string Address, byte[] Crl)> ReadAsync(string address)
        {
            try
            {
                return (address, await reader.ReadAsync(address, cancellationToken).ConfigureAwait(false));
            }
            catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException
                || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                throw new SettingTrialException($"{address}: {e.Message}", e);
            }
        }

        static void Verify(string address, string? problem)
        {
            if (problem is not null)
            {
                throw new SettingTrialException($"{address}: {problem}");
            }
        }
    }

    /// <inheritdoc/>
    public async Task TryAsync(SyslogSettings settings, CancellationToken cancellationToken)
    {
        var server = Combine(file, settings)!.CreateSender();
        try
        {
            await server.SendAsync([], cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException or TimeoutException)
        {
            throw new SettingTrialException($"{server.Server}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Completes the settings of the web interface with the certificate of AegisEST, which stays in the file.
    /// </summary>
    private static SyslogOptions? Combine(ControlOptions file, SyslogSettings settings) => settings.Server is not { } server
        ? null
        : new()
        {
            Server = server,
            Authorities = settings.Authorities,
            Fingerprint = settings.Fingerprint,
            Certificate = file.Syslog?.Certificate,
        };

    [LoggerMessage(EventId = 149, Level = LogLevel.Information,
        Message = "The setting {Name} saved in the web interface is used instead of the one of the configuration file")]
    private static partial void LogReplaced(ILogger logger, string name);

    [LoggerMessage(EventId = 150, Level = LogLevel.Error,
        Message = "The setting {Name} saved in the web interface cannot be used. The one of the configuration file is used instead")]
    private static partial void LogIgnored(ILogger logger, string name, Exception exception);
}

//===============================================================================================================
// Name        : Settings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Settings that can be changed from the web interface, and their rules.
// Description : A setting saved in the database replaces that of the configuration file when the control program
//               starts. The same rules apply when it is saved and when it is read again.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using AegisEST.Audit;
using AegisEST.Security;

namespace AegisEST.API;

/// <summary>Where to read the revocations.</summary>
/// <param name="Complete">Addresses of the complete CRLs.</param>
/// <param name="Delta">Addresses of the delta CRLs, which complete the others.</param>
public sealed record CrlSettings(IReadOnlyList<string> Complete, IReadOnlyList<string> Delta);

/// <summary>Where to send a copy of the audit log.</summary>
/// <param name="Server">Name or address of the server, and port if it is not 6514. Nothing for no copy.</param>
/// <param name="Authorities">Certificates of the only authorities to accept, in PEM.</param>
/// <param name="Fingerprint">Fingerprint of the only certificate to accept, instead of the authorities.</param>
public sealed record SyslogSettings(string? Server, string? Authorities, string? Fingerprint);

/// <summary>How long to keep the audit log.</summary>
/// <param name="Days">Days, from 30 to 36500. Nothing to keep every event.</param>
public sealed record RetentionSettings(int? Days);

/// <summary>Settings that only the configuration file can change.</summary>
/// <param name="Database">Path of the database.</param>
/// <param name="Logs">Folder of the technical log, if there is one.</param>
/// <param name="Listen">Address and port of the API.</param>
/// <param name="Authority">Authority that revokes the certificates, if there is one.</param>
/// <param name="GatewayAccount">Account of the gateway, if it is not the one of the control program.</param>
/// <param name="Access">Who has each role.</param>
public sealed record FileSettings(
    string Database, string? Logs, string Listen, string? Authority, string? GatewayAccount, IReadOnlyList<AccessView> Access);

/// <summary>Who has a role.</summary>
/// <param name="Role">Role.</param>
/// <param name="Members">Windows accounts and groups, then programs that connect with a certificate.</param>
public sealed record AccessView(Role Role, IReadOnlyList<string> Members);

/// <summary>What the control program uses, and what it can try before a change.</summary>
public interface IProgramSettings
{
    /// <summary>CRLs in use.</summary>
    CrlSettings Crls { get; }

    /// <summary>Syslog server in use.</summary>
    SyslogSettings Syslog { get; }

    /// <summary>Retention in use.</summary>
    RetentionSettings Retention { get; }

    /// <summary>What only the configuration file can change.</summary>
    FileSettings File { get; }

    /// <summary>Reads and verifies each CRL.</summary>
    /// <exception cref="SettingTrialException">One of them cannot be used.</exception>
    Task TryAsync(CrlSettings settings, CancellationToken cancellationToken);

    /// <summary>Connects to the syslog server, without sending anything.</summary>
    /// <exception cref="SettingTrialException">The server does not answer or is not recognized.</exception>
    Task TryAsync(SyslogSettings settings, CancellationToken cancellationToken);
}

/// <summary>A new setting was tried and does not work.</summary>
/// <param name="message">Why, sometimes in the language of the server.</param>
/// <param name="cause">Error of the trial, if there is one.</param>
public sealed class SettingTrialException(string message, Exception? cause = null) : Exception(message, cause);

/// <summary>Names, format and rules of the settings in the database.</summary>
public static class SettingRules
{
    /// <summary>Name of <see cref="CrlSettings"/> in the database.</summary>
    public const string Crls = "crls";

    /// <summary>Name of <see cref="SyslogSettings"/> in the database.</summary>
    public const string Syslog = "syslog";

    /// <summary>Name of <see cref="RetentionSettings"/> in the database.</summary>
    public const string Retention = "retention";

    /// <summary>Most addresses or authorities in one list.</summary>
    private const int LongestList = 10;

    /// <summary>Longest address.</summary>
    private const int LongestAddress = 500;

    // Strict, because a value that is read only in part would be a silent default.
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    /// <summary>Writes a setting for the database. Two equal settings give the same text.</summary>
    public static string Write<T>(T setting) => JsonSerializer.Serialize(setting, Json);

    /// <summary>Reads a setting of the database, and checks it again.</summary>
    /// <exception cref="InvalidDataException">It is damaged or no longer allowed.</exception>
    public static T Read<T>(string text, Func<T, T> check)
    {
        ArgumentNullException.ThrowIfNull(check);
        try
        {
            return check(JsonSerializer.Deserialize<T>(text, Json) ?? throw new InvalidDataException("The setting is empty."));
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"The setting is damaged: {e.Message}", e);
        }
    }

    /// <summary>Checks the addresses of the CRLs.</summary>
    /// <returns>The same addresses, without the spaces around them.</returns>
    /// <exception cref="InvalidDataException">An address is not allowed.</exception>
    public static CrlSettings Check(CrlSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var checkedOnes = new CrlSettings(Clean(settings.Complete), Clean(settings.Delta));
        if (checkedOnes.Complete.Count == 0)
        {
            throw new InvalidDataException("At least one complete CRL is necessary: without it, every renewal is refused.");
        }

        var all = checkedOnes.Complete.Concat(checkedOnes.Delta).ToList();
        if (all.FirstOrDefault(a => !IsWeb(a) && !Path.IsPathFullyQualified(a)) is { } wrong)
        {
            throw new InvalidDataException($"{wrong} is not an http:// or https:// address.");
        }

        return all.GroupBy(a => a).FirstOrDefault(g => g.Count() > 1) is { } twice
            ? throw new InvalidDataException($"{twice.Key} is there twice.")
            : checkedOnes;
    }

    /// <summary>Checks how the syslog server is reached and recognized.</summary>
    /// <returns>The same settings, with the certificates only: a key that would be there by mistake is not kept.</returns>
    /// <exception cref="InvalidDataException">A value is not valid.</exception>
    public static SyslogSettings Check(SyslogSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        // An empty certificate or fingerprint is a mistake. Read as "none", it would have the system decide which
        // servers to accept.
        var (server, authorities, fingerprint) = (Clean(settings.Server), settings.Authorities?.Trim(), settings.Fingerprint?.Trim());
        if (server is null)
        {
            return authorities is null && fingerprint is null
                ? new(null, null, null)
                : throw new InvalidDataException("The address of the syslog server is missing.");
        }

        ParseServer(server);
        if (authorities is not null && fingerprint is not null)
        {
            throw new InvalidDataException("A syslog server is recognized by its authority or by its fingerprint, not both.");
        }

        if (fingerprint is not null)
        {
            CertificateFingerprint.Parse(fingerprint);
        }

        return new(server, authorities is null ? null : ReadAuthorities(authorities).ExportCertificatePems(), fingerprint);
    }

    /// <summary>Checks the retention of the audit log.</summary>
    /// <exception cref="InvalidDataException">The number of days is not allowed.</exception>
    public static RetentionSettings Check(RetentionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return settings.Days is < 30 or > 36500
            ? throw new InvalidDataException("The audit log can be kept from 30 to 36500 days.")
            : settings;
    }

    /// <summary>Reads the address of a syslog server.</summary>
    /// <exception cref="InvalidDataException">It is not a name or an address, with a port or not.</exception>
    public static (string Host, int Port) ParseServer(string server)
    {
        ArgumentNullException.ThrowIfNull(server);

        // Read as an address, which handles names, IPv4, and IPv6 between brackets. Anything other than a host and a
        // port is refused.
        if (!Uri.TryCreate($"syslog://{server}", UriKind.Absolute, out var address) || address.Host.Length == 0
            || address.Port == 0 || address.PathAndQuery is not ("" or "/") || address.UserInfo.Length > 0
            || server.EndsWith('/'))
        {
            throw new InvalidDataException($"{server} is not a valid syslog server address.");
        }

        return (address.IdnHost, address.IsDefaultPort ? SyslogSender.DefaultPort : address.Port);
    }

    /// <summary>Reads the certificates of the authorities of a syslog server.</summary>
    /// <exception cref="InvalidDataException">The text holds no certificate, too many, or a damaged one.</exception>
    public static X509Certificate2Collection ReadAuthorities(string pem)
    {
        var authorities = new X509Certificate2Collection();
        try
        {
            authorities.ImportFromPem(pem);
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException($"The certificates of the authorities cannot be read: {e.Message}", e);
        }

        return authorities.Count is >= 1 and <= LongestList
            ? authorities
            : throw new InvalidDataException($"From 1 to {LongestList} certificates of authorities are expected, in PEM.");
    }

    /// <summary>Tells whether an address is the one of a web server, without a name and a password.</summary>
    internal static bool IsWeb(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    /// <summary>Removes the spaces and the empty lines of a list of addresses.</summary>
    private static List<string> Clean(IReadOnlyList<string> addresses)
    {
        var cleaned = addresses.Select(a => Clean(a)).OfType<string>().ToList();
        return cleaned.Count > LongestList || cleaned.Any(a => a.Length > LongestAddress)
            ? throw new InvalidDataException($"A list has at most {LongestList} addresses of {LongestAddress} characters.")
            : cleaned;
    }

    /// <summary>Removes the spaces around a text. An empty field of a form is no value.</summary>
    private static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();
}

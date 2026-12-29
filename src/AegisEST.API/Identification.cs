//===============================================================================================================
// Name        : Identification.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tells who calls the API, and with which roles.
// Description : - Programs: the fingerprint of their certificate (SHA-256).
//               - People: their Windows account and its groups. NTLM is refused, because another server could
//                 relay it.
//===============================================================================================================

using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Principal;
using System.Text.Encodings.Web;
using AegisEST.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AegisEST.API;

/// <summary>Programs known by their certificate.</summary>
internal sealed class KnownClients
{
    private readonly IReadOnlyList<(CertificateFingerprint Fingerprint, ClientOptions Client)> _clients;

    /// <summary>
    /// Checks the configured programs, so that a mistake stops the start instead of refusing them later.
    /// </summary>
    public KnownClients(IReadOnlyList<ClientOptions> clients)
    {
        foreach (var client in clients)
        {
            if (string.IsNullOrWhiteSpace(client.Name) || client.Roles.Count == 0
                || clients.Count(c => c.Name == client.Name) > 1)
            {
                throw new InvalidDataException("Each API client needs a name of its own and a role.");
            }
        }

        // SHA-1 is only tolerated elsewhere to recognize a server: it is too weak to give an identity.
        _clients = [.. clients.Select(c => (CertificateFingerprint.Parse(c.Fingerprint), c))];
        if (_clients.Any(c => c.Fingerprint.Algorithm != System.Security.Cryptography.HashAlgorithmName.SHA256))
        {
            throw new InvalidDataException("An API client is recognized by a SHA-256 fingerprint only.");
        }
    }

    /// <summary>Whether to ask for a certificate during the handshake.</summary>
    public bool Any => _clients.Count > 0;

    /// <summary>Finds the client. The handshake has proved that it holds the key of its certificate.</summary>
    public ClientOptions? Find(HttpContext context, DateTimeOffset now) =>
        context.Connection.ClientCertificate is { } certificate
        && now >= certificate.NotBefore && now < certificate.NotAfter
            ? _clients.FirstOrDefault(c => c.Fingerprint.Matches(certificate)).Client
            : null;
}

/// <summary>
/// Identifies the programs that show a known certificate. It writes nothing to the log: anyone could fill it.
/// </summary>
internal sealed class CertificateIdentification(
    KnownClients clients, TimeProvider clock, IOptionsMonitor<AuthenticationSchemeOptions> options, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, NullLoggerFactory.Instance, encoder)
{
    /// <summary>Name of this scheme.</summary>
    public const string Name = "Certificate";

    /// <summary>Gives its name and its roles to a known program.</summary>
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // "No result" and not "failure": the caller then receives the same answer as without a certificate.
        if (clients.Find(Context, clock.GetUtcNow()) is not { } client)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var principal = Callers.Create($"certificate:{client.Name}", client.Roles);
        return Task.FromResult(AuthenticateResult.Success(new(principal, Name)));
    }
}

/// <summary>Gives their roles to Windows accounts.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsRoles : IClaimsTransformation
{
    private readonly IReadOnlyList<(Role Role, SecurityIdentifier Account)> _accounts;

    /// <summary>
    /// Finds the accounts once, at the start: a group that does not exist is a mistake to report at once.
    /// </summary>
    public WindowsRoles(IReadOnlyDictionary<Role, IReadOnlyList<string>> roles) =>
        _accounts = [.. roles.SelectMany(r => r.Value.Select(a => (r.Key, Resolve(a))))];

    /// <summary>Replaces the Windows identity by one that only holds the name and the roles.</summary>
    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        if (principal.Identity is not WindowsIdentity windows)
        {
            return Task.FromResult(principal);
        }

        // NTLM can be relayed by another server. Kerberos names the server that it is meant for.
        if (!windows.AuthenticationType!.Equals("Kerberos", StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(Callers.Create(windows.Name, [], Callers.KerberosRequired));
        }

        return Task.FromResult(Callers.Create(windows.Name, Of(windows)));
    }

    /// <summary>Gives the roles of an account.</summary>
    public IReadOnlyList<Role> Of(WindowsIdentity windows)
    {
        // Windows knows the groups of the account, those that contain other groups included.
        var account = new WindowsPrincipal(windows);
        return [.. _accounts.Where(a => account.IsInRole(a.Account)).Select(a => a.Role).Distinct()];
    }

    /// <summary>Turns a name into an identifier, which stays the same if the account is renamed.</summary>
    private static SecurityIdentifier Resolve(string account)
    {
        try
        {
            return (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException e)
        {
            throw new InvalidDataException($"The account {account} does not exist.", e);
        }
    }
}

/// <summary>What is known of the caller.</summary>
internal static class Callers
{
    /// <summary>Marks a Windows account that did not use Kerberos.</summary>
    public const string KerberosRequired = "kerberos-required";

    /// <summary>Marks a caller who signed in on this site.</summary>
    public const string Session = "session";

    /// <summary>Builds the identity of a caller, whatever the way it connected.</summary>
    public static ClaimsPrincipal Create(string name, IEnumerable<Role> roles, params string[] marks) => new(
        new ClaimsIdentity(
            [
                new(ClaimTypes.Name, name),
                .. roles.Distinct().Order().Select(r => new Claim(ClaimTypes.Role, r.ToString())),
                .. marks.Select(m => new Claim(m, "")),
            ],
            "AegisEST"));

    /// <summary>Lists the roles of a caller.</summary>
    public static IReadOnlyList<Role> Roles(this ClaimsPrincipal caller) =>
        [.. Enum.GetValues<Role>().Where(r => caller.IsInRole(r.ToString()))];
}

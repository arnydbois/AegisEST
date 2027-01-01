//===============================================================================================================
// Name        : ServerChecks.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks what other administrators had to prepare for the EST server.
// Description : Accounts, access groups, DNS and Kerberos names, certificates, ports and template. Only what would
//               prevent the services from starting is refused: the rest can be corrected later.
//===============================================================================================================

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace AegisEST.Installation;

/// <summary>Result of a check.</summary>
public enum FindingLevel
{
    /// <summary>What was expected.</summary>
    Good,

    /// <summary>Something that the assistant will create or change.</summary>
    Planned,

    /// <summary>Something will not work, or could not be checked.</summary>
    Warning,

    /// <summary>The installation would fail.</summary>
    Error,
}

/// <summary>Result of a check, for the administrator.</summary>
/// <param name="Level">Gravity.</param>
/// <param name="Text">Key of the explanation, in the texts of the assistants.</param>
/// <param name="Values">Values to put in the explanation.</param>
public sealed record Finding(FindingLevel Level, string Text, params object[] Values)
{
    /// <summary>Step that will make a planned change, if it is known.</summary>
    public InstallationStep? Step { get; init; }
}

/// <summary>Checks made before the installation.</summary>
[SupportedOSPlatform("windows")]
public static class ServerChecks
{
    /// <summary>Checks everything. It can take the time of several exchanges with the domain.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="webName">DNS name that the administrators will open. Empty if it is not known.</param>
    /// <param name="installed">Settings in use, whose ports are taken by AegisEST itself.</param>
    public static IReadOnlyList<Finding> Run(ServerSettings settings, string webName, ServerSettings? installed)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(webName);
        var findings = new List<Finding>();

        var control = Account(settings.ControlAccount, findings);
        var gateway = Account(settings.GatewayAccount, findings);
        foreach (var member in settings.Readers.Concat(settings.Operators).Concat(settings.Administrators)
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // The control program does not start with an unknown name.
            Try(() => Find(member) is null ? new(FindingLevel.Error, "UnknownMember", member) : new(FindingLevel.Good, "KnownMember", member));
        }

        Certificate(settings.GatewayCertificate, "");
        Certificate(settings.WebCertificate, webName);
        HashSet<int> own = [.. Own("AegisEST.Gateway", installed?.GatewayListen), .. Own("AegisEST.Service", installed?.WebListen)];
        Port(settings.GatewayListen);
        Port(settings.WebListen);
        if (webName.Length > 0)
        {
            Try(() => Name(webName));
            if (control is not null)
            {
                Try(() => Kerberos(webName, control));
            }
        }

        if (gateway is not null)
        {
            Try(() => Templates(settings.Authority, gateway));
        }

        return findings;

        // When AegisEST is stopped, something else can have taken its port.
        static int[] Own(string service, string? listen) =>
            IPEndPoint.TryParse(listen ?? "", out var used) && WindowsServices.IsRunning(service) ? [used.Port] : [];

        void Try(Func<Finding> check) => ServerChecks.Try(findings, check);

        void Certificate(string thumbprint, string name)
        {
            if (thumbprint.Length > 0)
            {
                Try(() => ServerCertificates.Check(thumbprint, name, DateTimeOffset.Now));
            }
        }

        void Port(string listen)
        {
            // A port can go from one program to the other: both stop before they start again.
            var wanted = IPEndPoint.Parse(listen);
            if (!own.Contains(wanted.Port))
            {
                Try(() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(l => Overlaps(l, wanted))
                    ? new(FindingLevel.Error, "UsedPort", wanted.Port)
                    : new(FindingLevel.Good, "FreePort", wanted.Port));
            }
        }
    }

    /// <summary>Whether two programs could not listen there at the same time.</summary>
    internal static bool Overlaps(IPEndPoint first, IPEndPoint second) =>
        first.Port == second.Port
        && (first.Address.Equals(second.Address) || new[] { first, second }.Any(
            e => e.Address.Equals(IPAddress.Any) || e.Address.Equals(IPAddress.IPv6Any)));

    /// <summary>Keeps the result of a check, or the reason why it was not possible.</summary>
    /// <remarks>An unexpected answer of the domain must not prevent an installation that could work.</remarks>
    internal static void Try(List<Finding> findings, Func<Finding> check)
    {
        try
        {
            findings.Add(check());
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException
            or DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or UnauthorizedAccessException
            or SocketException or NetworkInformationException or ArgumentException)
        {
            findings.Add(new(FindingLevel.Warning, "NotChecked", e.Message));
        }
    }

    /// <summary>Checks a gMSA, and finds its identifier.</summary>
    internal static SecurityIdentifier? Account(string account, List<Finding> findings)
    {
        var found = Find(account);
        if (found is null)
        {
            findings.Add(new(FindingLevel.Error, "UnknownAccount", account));
            return null;
        }

        Try(findings, () => DomainDirectory.Test(account) switch
        {
            ManagedAccountState.Usable => new(FindingLevel.Good, "UsableAccount", account),
            ManagedAccountState.Refused => new(FindingLevel.Warning, "RefusedAccount", account, Environment.MachineName),
            _ => new(FindingLevel.Warning, "OrdinaryAccount", account),
        });
        return found;
    }

    private static SecurityIdentifier? Find(string account)
    {
        try
        {
            return WindowsRights.Resolve(account);
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>Checks that a DNS name leads to this server, without an alias.</summary>
    private static Finding Name(string name)
    {
        IPHostEntry found;
        try
        {
            found = Dns.GetHostEntry(name);
        }
        catch (SocketException)
        {
            return new(FindingLevel.Warning, "UnknownName", name);
        }

        var own = NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(i => i.GetIPProperties().UnicastAddresses).Select(a => a.Address).ToHashSet();
        return !found.AddressList.Any(own.Contains) ? new(FindingLevel.Warning, "OtherServer", name)
            // With an alias, a browser can ask Kerberos for the name of the server instead.
            : !found.HostName.Equals(name, StringComparison.OrdinalIgnoreCase) && found.HostName.Contains('.', StringComparison.Ordinal)
                ? new(FindingLevel.Warning, "AliasName", name, found.HostName)
                // The Kerberos name of the server cannot belong to the website and to AegisEST.
                : IsServer(name) && WindowsServices.Find("W3SVC") is not null ? new(FindingLevel.Warning, "ServerName", name)
                : new(FindingLevel.Good, "GoodName", name);
    }

    /// <summary>Whether this is the name of this server itself, with or without its domain.</summary>
    private static bool IsServer(string name)
    {
        var own = IPGlobalProperties.GetIPGlobalProperties();
        return name.Equals(own.HostName, StringComparison.OrdinalIgnoreCase)
            || name.Equals($"{own.HostName}.{own.DomainName}", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Checks that the Kerberos name of the web interface belongs to the control program.</summary>
    private static Finding Kerberos(string name, SecurityIdentifier control)
    {
        var principal = $"HTTP/{name}";
        return DomainDirectory.FindOwner(principal) is not { } owner ? new(FindingLevel.Warning, "NoPrincipal", principal)
            : Find(owner) == control ? new(FindingLevel.Good, "GoodPrincipal", principal)
            : new(FindingLevel.Warning, "OtherPrincipal", principal, owner);
    }

    /// <summary>Checks that the gateway may enroll with a template of the authority.</summary>
    private static Finding Templates(string address, SecurityIdentifier gateway)
    {
        var authority = DomainDirectory.ListAuthorities().FirstOrDefault(
            a => a.Address.Equals(address, StringComparison.OrdinalIgnoreCase));
        if (authority is null)
        {
            return new(FindingLevel.Warning, "UnknownAuthority", address);
        }

        var allowed = DomainDirectory.ListAllowed(authority.Templates, gateway);
        return allowed.Count == 0
            ? new(FindingLevel.Warning, "NoTemplate", address)
            : new(FindingLevel.Good, "GoodTemplates", string.Join(", ", allowed));
    }
}

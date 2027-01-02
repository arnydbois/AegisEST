//===============================================================================================================
// Name        : DomainDirectory.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the directory of the domain, and never changes it.
// Description : Authorities of the domain, with the templates that an account may enroll with, state of a gMSA on this
//               server and owner of a Kerberos name.
//===============================================================================================================

using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace AegisEST.Installation;

/// <summary>An AD CS authority of the domain.</summary>
/// <param name="Address">Address, as <c>server\name of the authority</c>.</param>
/// <param name="Templates">Templates that it issues.</param>
public sealed record DomainAuthority(string Address, IReadOnlyList<string> Templates);

/// <summary>What the domain says of a gMSA on this server.</summary>
internal enum ManagedAccountState
{
    /// <summary>No account has this name.</summary>
    Missing = 1,

    /// <summary>The account is not a gMSA.</summary>
    Ordinary = 2,

    /// <summary>This server may not retrieve its password.</summary>
    Refused = 3,

    /// <summary>This server can use it.</summary>
    Usable = 4,
}

/// <summary>Directory of the domain of this server, read under the account of the administrator.</summary>
[SupportedOSPlatform("windows")]
public static class DomainDirectory
{
    /// <summary>Right to enroll with a template, defined by Microsoft in MS-CRTD.</summary>
    private static readonly Guid Enroll = new("0e10c968-78fb-11d2-90d4-00c04f79dc55");

    /// <summary>Lists the enterprise authorities.</summary>
    /// <exception cref="COMException">The directory does not answer.</exception>
    public static IReadOnlyList<DomainAuthority> ListAuthorities()
    {
        using var results = Search("Enrollment Services", "(objectClass=pKIEnrollmentService)", "cn", "dNSHostName", "certificateTemplates");
        return
        [
            .. results.Cast<SearchResult>().Select(r => new DomainAuthority(
                $@"{r.Properties["dNSHostName"][0]}\{r.Properties["cn"][0]}",
                [.. r.Properties["certificateTemplates"].Cast<string>()])),
        ];
    }

    /// <summary>Among some templates, finds those that an account may enroll with, directly or through a group.</summary>
    internal static IReadOnlyList<string> ListAllowed(IReadOnlyList<string> templates, SecurityIdentifier account)
    {
        var identities = Groups(account);
        using var results = Search("Certificate Templates", "(objectClass=pKICertificateTemplate)", "cn", "ntSecurityDescriptor");
        return
        [
            .. results.Cast<SearchResult>()
                .Where(r => templates.Contains((string)r.Properties["cn"][0], StringComparer.OrdinalIgnoreCase)
                    && CanEnroll((byte[])r.Properties["ntSecurityDescriptor"][0], identities))
                .Select(r => (string)r.Properties["cn"][0]),
        ];
    }

    /// <summary>Lists the templates of an authority that can give a certificate to this server at once, under the account of
    /// the administrator. Those with an elliptic curve come first.</summary>
    /// <param name="authority">Authority, as <c>server\name of the authority</c>.</param>
    /// <exception cref="COMException">The directory does not answer.</exception>
    public static IReadOnlyList<ServerTemplate> ListServerTemplates(string authority)
    {
        var published = ListAuthorities().FirstOrDefault(a => a.Address.Equals(authority, StringComparison.OrdinalIgnoreCase))?.Templates ?? [];
        using var user = WindowsIdentity.GetCurrent();
        var allowed = ListAllowed(published, user.User!);
        using var results = Search(
            "Certificate Templates", "(objectClass=pKICertificateTemplate)", "cn", "displayName", "pKIExtendedKeyUsage",
            "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "msPKI-Minimal-Key-Size", "msPKI-RA-Application-Policies");
        return
        [
            .. results.Cast<SearchResult>()
                .Where(r => allowed.Contains(Text(r, "cn"), StringComparer.OrdinalIgnoreCase))
                .Select(r => CertificateEnrollment.Read(
                    Text(r, "cn"), Text(r, "displayName"), [.. r.Properties["pKIExtendedKeyUsage"].Cast<string>()],
                    Number(r, "msPKI-Certificate-Name-Flag"), Number(r, "msPKI-Enrollment-Flag"), Number(r, "msPKI-RA-Signature"),
                    Number(r, "msPKI-Minimal-Key-Size"), Text(r, "msPKI-RA-Application-Policies")))
                .OfType<ServerTemplate>()
                .OrderBy(t => t.Algorithm, StringComparer.Ordinal).ThenBy(t => t.Title, StringComparer.CurrentCulture),
        ];

        static string Text(SearchResult result, string name) => result.Properties[name] is { Count: > 0 } values ? (string)values[0] : "";

        static int Number(SearchResult result, string name) => result.Properties[name] is { Count: > 0 } values ? (int)values[0] : 0;
    }

    /// <summary>Whether the rights of a template let one of these identities enroll.</summary>
    internal static bool CanEnroll(byte[] descriptor, IReadOnlySet<SecurityIdentifier> identities)
    {
        const int extendedRight = 0x100;
        var rights = new RawSecurityDescriptor(descriptor, 0).DiscretionaryAcl;
        var matching = (rights ?? new RawAcl(GenericAcl.AclRevision, 0)).OfType<QualifiedAce>()
            .Where(a => !a.AceFlags.HasFlag(AceFlags.InheritOnly)
                && (a.AccessMask & extendedRight) != 0
                && identities.Contains(a.SecurityIdentifier)
                // Without a type, the entry covers every extended right.
                && (a is not ObjectAce typed || !typed.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent) || typed.ObjectAceType == Enroll))
            .ToList();
        return matching.Exists(a => a.AceQualifier == AceQualifier.AccessAllowed)
            && !matching.Exists(a => a.AceQualifier == AceQualifier.AccessDenied);
    }

    /// <summary>Rights that these identities have on an object that has no typed entries, such as an authority.</summary>
    internal static int Granted(byte[] descriptor, IReadOnlySet<SecurityIdentifier> identities)
    {
        var entries = (new RawSecurityDescriptor(descriptor, 0).DiscretionaryAcl ?? new RawAcl(GenericAcl.AclRevision, 0))
            .OfType<CommonAce>().Where(a => identities.Contains(a.SecurityIdentifier)).ToList();
        return Sum(AceQualifier.AccessAllowed) & ~Sum(AceQualifier.AccessDenied);

        int Sum(AceQualifier qualifier) =>
            entries.Where(a => a.AceQualifier == qualifier).Aggregate(0, (sum, a) => sum | a.AccessMask);
    }

    /// <summary>Asks whether this server can use a gMSA.</summary>
    /// <param name="account">Account, as <c>EXAMPLE\est-control$</c>.</param>
    internal static ManagedAccountState Test(string account)
    {
        var name = account[(account.IndexOf('\\', StringComparison.Ordinal) + 1)..].TrimEnd('$');
        var status = NetQueryServiceAccount(null, name, 0, out var buffer);
        if (status != 0)
        {
            throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
        }

        try
        {
            // Windows also tells an account that can be installed from one that already is. Both can be used.
            return (ManagedAccountState)Math.Min(Marshal.ReadInt32(buffer), (int)ManagedAccountState.Usable);
        }
        finally
        {
            _ = NetApiBufferFree(buffer);
        }
    }

    /// <summary>Finds the account that has a Kerberos name, or gives <see langword="null"/> if none or several have it.</summary>
    /// <param name="name">Name, as <c>HTTP/est.example.com</c>.</param>
    internal static string? FindOwner(string name)
    {
        const int servicePrincipal = 10;
        const int domainAndAccount = 2;
        var size = 1024;
        var owner = new char[size];
        return TranslateName(name, servicePrincipal, domainAndAccount, owner, ref size) ? new string(owner).Split('\0')[0] : null;
    }

    /// <summary>Identities of an account: itself, its groups with those that contain them, and those of every account.</summary>
    internal static HashSet<SecurityIdentifier> Groups(SecurityIdentifier account)
    {
        using var entry = new DirectoryEntry($"LDAP://<SID={account.Value}>");
        entry.RefreshCache(["tokenGroups"]);
        return
        [
            account,
            new(WellKnownSidType.WorldSid, null),
            new(WellKnownSidType.AuthenticatedUserSid, null),
            .. entry.Properties["tokenGroups"].Cast<byte[]>().Select(g => new SecurityIdentifier(g, 0)),
        ];
    }

    /// <summary>Searches a container of the public key services, which are in the configuration of the forest.</summary>
    private static SearchResultCollection Search(string container, string filter, params string[] properties)
    {
        using var root = new DirectoryEntry("LDAP://RootDSE");
        using var services = new DirectoryEntry(
            $"LDAP://CN={container},CN=Public Key Services,CN=Services,{root.Properties["configurationNamingContext"].Value}");
        using var searcher = new DirectorySearcher(services, filter, properties)
        {
            PageSize = 500,
            // The rights only: the auditing part needs a privilege.
            SecurityMasks = SecurityMasks.Dacl,
        };
        return searcher.FindAll();
    }

    [DllImport("logoncli.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetQueryServiceAccount(string? server, string account, int level, out nint buffer);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetApiBufferFree(nint buffer);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int LsaNtStatusToWinError(int status);

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "TranslateNameW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool TranslateName(string name, int format, int wanted, [Out] char[] translated, ref int size);
}

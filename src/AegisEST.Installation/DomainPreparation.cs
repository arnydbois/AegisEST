//===============================================================================================================
// Name        : DomainPreparation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Creates in the domain what the servers of AegisEST need.
// Description : gMSAs, Kerberos name, access groups and DNS name, through LDAP under the account of the administrator. It
//               first makes a plan, which is shown. What exists is kept, and what belongs to something else is refused.
//===============================================================================================================

using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;

namespace AegisEST.Installation;

/// <summary>Preparation of a domain. One connection is kept, so that everything goes to the same domain controller.</summary>
public sealed class DomainPreparation : IDisposable
{
    private const string ManagedClass = "msDS-GroupManagedServiceAccount";
    private const string Readers = "msDS-GroupMSAMembership";
    private const string Principals = "servicePrincipalName";

    /// <summary>Members shown for an existing group.</summary>
    private const int MostMembers = 10;

    /// <summary>Steps of the preparation.</summary>
    public static IReadOnlyList<InstallationStep> Steps { get; } =
        [InstallationStep.Accounts, InstallationStep.Principal, InstallationStep.Groups, InstallationStep.Address];

    private readonly LdapConnection _connection;
    private readonly string _domain;
    private readonly string _configuration;
    private readonly string _forest;

    /// <summary>Connects to the domain of this computer.</summary>
    /// <exception cref="DirectoryException">The domain does not answer.</exception>
    private DomainPreparation()
        : this(Open())
    {
    }

    /// <summary>Uses a connection that is ready.</summary>
    internal DomainPreparation(LdapConnection connection)
    {
        _connection = connection;
        try
        {
            var root = Read("", "defaultNamingContext", "configurationNamingContext", "rootDomainNamingContext")!;
            _domain = Text(root, "defaultNamingContext")!;
            _configuration = Text(root, "configurationNamingContext")!;
            _forest = Text(root, "rootDomainNamingContext")!;
            DnsDomain = string.Join('.', _domain.Split(',').Select(p => p[3..]));
            ShortDomain = Text(
                Find($"CN=Partitions,{_configuration}", $"(&(objectClass=crossRef)(nCName={_domain}))", "nETBIOSName").Single(), "nETBIOSName")!;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <summary>DNS name of the domain.</summary>
    public string DnsDomain { get; }

    /// <summary>Name of the domain in front of an account.</summary>
    public string ShortDomain { get; }

    /// <inheritdoc/>
    public void Dispose() => _connection.Dispose();

    /// <summary>Shows what would be done, without changing anything.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    internal IReadOnlyList<Finding> Plan(DomainSettings settings) => [.. Prepare(settings).Select(c => c.Finding with { Step = c.Step })];

    /// <summary>Shows what would be done, or why the directory cannot tell.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    public static IReadOnlyList<Finding> Check(DomainSettings settings) => Check(() => new(), settings);

    /// <summary>Creates what is missing. A new plan is made first, because the domain can have changed.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="progress">Receives each step when it begins.</param>
    /// <exception cref="InstallationException">A step failed.</exception>
    public static Task ApplyAsync(DomainSettings settings, IProgress<InstallationStep> progress) => ApplyAsync(() => new(), settings, progress);

    /// <summary>Does the same with another connection.</summary>
    internal static IReadOnlyList<Finding> Check(Func<DomainPreparation> open, DomainSettings settings)
    {
        try
        {
            using var preparation = open();
            return preparation.Plan(settings);
        }
        catch (LdapException e)
        {
            return [new(FindingLevel.Error, "NoDomain", e.Message)];
        }
        catch (DirectoryException e)
        {
            return [new(FindingLevel.Error, "NotChecked", Explain(e))];
        }
    }

    /// <summary>Does the same with another connection.</summary>
    internal static Task ApplyAsync(Func<DomainPreparation> open, DomainSettings settings, IProgress<InstallationStep> progress) =>
        InstallationRun.RunAsync(progress, begin =>
        {
            begin(InstallationStep.Accounts);
            try
            {
                using var preparation = open();
                preparation.Apply(settings, begin);
            }
            catch (DirectoryException e)
            {
                throw new InvalidDataException(Explain(e), e);
            }

            return Task.CompletedTask;
        });

    /// <summary>Says what the directory answered. .NET only says it in English.</summary>
    private static string Explain(DirectoryException error) => error switch
    {
        LdapException => Texts.Get("Finding.NoDomain", error.Message),
        DirectoryOperationException { Response: { } answer } => answer.ResultCode == ResultCode.InsufficientAccessRights
            ? Texts.Get("Error.AccessDenied") : Texts.Get("Error.Directory", answer.ResultCode, answer.ErrorMessage),
        _ => error.Message,
    };

    private void Apply(DomainSettings settings, Action<InstallationStep> begin)
    {
        var plan = Prepare(settings);
        if (plan.Find(c => c.Finding.Level == FindingLevel.Error) is { } refused)
        {
            throw new InvalidDataException(Texts.Of(refused.Finding));
        }

        foreach (var step in plan.GroupBy(c => c.Step).OrderBy(g => g.Key))
        {
            begin(step.Key);
            foreach (var change in step)
            {
                change.Apply?.Invoke();
            }
        }
    }

    /// <summary>Connects with the account of the administrator. The exchanges are signed and encrypted.</summary>
    private static LdapConnection Open()
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier((string?)null)) { AuthType = AuthType.Negotiate };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (OperatingSystem.IsWindows())
        {
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
        }

        connection.Bind();
        return connection;
    }

    private List<Change> Prepare(DomainSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var plan = new List<Change>();
        var est = PrepareComputer(settings.EstServer, plan);
        var authority = PrepareComputer(settings.AuthorityServer, plan);
        PrepareAccount(settings.GatewayName, settings.EstServer, est, plan);
        PrepareAccount(settings.ControlName, settings.EstServer, est, plan);
        PrepareAccount(settings.PublisherName, settings.AuthorityServer, authority, plan);
        if (plan.Exists(c => c.Finding.Text == "NewAccount"))
        {
            // An existing account shows that the key exists. Only a domain administrator can read it.
            plan.Insert(0, PrepareKey());
        }

        plan.Add(PreparePrincipal(settings));

        // The same existing group can have several roles.
        plan.AddRange(new[] { settings.ReaderGroup, settings.OperatorGroup, settings.AdministratorGroup }
            .DistinctBy(g => ShortName(g.Name), StringComparer.OrdinalIgnoreCase).Select(PrepareGroup));
        plan.Add(PrepareAddress(settings.WebName, IPAddress.Parse(settings.WebAddress)));
        return plan;
    }

    /// <summary>The domain controllers compute the passwords of the gMSAs from this key.</summary>
    private Change PrepareKey()
    {
        var keys = Find(
            $"CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,{_configuration}", "(objectClass=msKds-ProvRootKey)", "cn");
        return new(InstallationStep.Accounts, keys.Count > 0
            ? new(FindingLevel.Good, "KnownKdsKey") : new(FindingLevel.Error, "NoKdsKey"));
    }

    /// <summary>Finds a computer, and gives its identifier.</summary>
    private byte[]? PrepareComputer(string name, List<Change> plan)
    {
        var found = FindAccount(name + "$", "objectSid", "objectClass");
        if (found is not null && Values(found, "objectClass").Contains("computer") && !IsManaged(found))
        {
            return Bytes(found, "objectSid");
        }

        plan.Add(new(InstallationStep.Accounts, new(FindingLevel.Error, "UnknownComputer", name)));
        return null;
    }

    /// <summary>Creates a gMSA, or lets one more computer use an existing one.</summary>
    private void PrepareAccount(string name, string server, byte[]? computer, List<Change> plan)
    {
        if (computer is null)
        {
            return;
        }

        var shown = $@"{ShortDomain}\{name}$";
        var found = FindAccount(name + "$", "objectClass", Readers);
        if (found is null)
        {
            plan.Add(new(InstallationStep.Accounts, new(FindingLevel.Planned, "NewAccount", shown, server), () => Send(new AddRequest(
                $"CN={name},{Container("1EB93889E40C45DF9F0C64D23BBB6237")}",
                new("objectClass", ManagedClass),
                new("sAMAccountName", name + "$"),
                new("dNSHostName", $"{name}.{DnsDomain}"),
                new("userAccountControl", "4096"),
                new("msDS-ManagedPasswordInterval", "30"),
                // AES-256 only.
                new("msDS-SupportedEncryptionTypes", "16"),
                new(Readers, DirectoryFormats.Allow(null, computer))))));
            return;
        }

        if (!IsManaged(found))
        {
            plan.Add(new(InstallationStep.Accounts, new(FindingLevel.Error, "OtherAccount", shown)));
            return;
        }

        var readers = Bytes(found, Readers);
        plan.Add(readers is not null && DirectoryFormats.Allows(readers, Identities(server, computer))
            ? new(InstallationStep.Accounts, new(FindingLevel.Good, "KeptAccount", shown, server))
            : new(InstallationStep.Accounts, new(FindingLevel.Planned, "ExtendedAccount", shown, server), () => Send(new ModifyRequest(
                found.DistinguishedName, DirectoryAttributeOperation.Replace, Readers, DirectoryFormats.Allow(readers, computer)))));
    }

    /// <summary>The browsers ask Kerberos for this name. Two accounts with the same name would break the sign-in.</summary>
    private Change PreparePrincipal(DomainSettings settings)
    {
        var principal = "HTTP/" + settings.WebName;
        var account = settings.ControlName + "$";
        var owners = Find(_domain, $"({Principals}={principal})", "sAMAccountName").ConvertAll(o => Text(o, "sAMAccountName")!);
        return owners.Find(o => !o.Equals(account, StringComparison.OrdinalIgnoreCase)) is { } other
            ? new(InstallationStep.Principal, new(FindingLevel.Error, "TakenPrincipal", principal, $@"{ShortDomain}\{other}"))
            : owners.Count > 0 ? new(InstallationStep.Principal, new(FindingLevel.Good, "GoodPrincipal", principal))
            : new(InstallationStep.Principal, new(FindingLevel.Planned, "NewPrincipal", principal, $@"{ShortDomain}\{account}"), () =>
                Send(new ModifyRequest(
                    // Found again: the account may have been created just before.
                    FindAccount(account, "cn")!.DistinguishedName, DirectoryAttributeOperation.Add, Principals, principal)));
    }

    /// <summary>Creates a group, or shows who already is in an existing one: all of them receive the role.</summary>
    private Change PrepareGroup(AccessGroup group)
    {
        const int globalSecurity = unchecked((int)0x80000002);
        const int security = unchecked((int)0x80000000);
        var name = ShortName(group.Name);
        var shown = $@"{ShortDomain}\{name}";
        if (name.Length != group.Name.Length && !group.Name.StartsWith(ShortDomain + '\\', StringComparison.OrdinalIgnoreCase))
        {
            return new(InstallationStep.Groups, new(FindingLevel.Error, "OtherDomain", group.Name, ShortDomain));
        }

        var found = FindAccount(name, "objectClass", "groupType", "member");
        if (found is null)
        {
            return group.Exists
                ? new(InstallationStep.Groups, new(FindingLevel.Error, "UnknownGroup", shown))
                : new(InstallationStep.Groups, new(FindingLevel.Planned, "NewGroup", shown), () => Send(new AddRequest(
                    $"CN={name},{Container("A9D1CA15768811D1ADED00C04FD8D5CD")}",
                    new("objectClass", "group"),
                    new("sAMAccountName", name),
                    new("groupType", globalSecurity.ToString(CultureInfo.InvariantCulture)))));
        }

        // A distribution list gives no right.
        if (!int.TryParse(Text(found, "groupType"), CultureInfo.InvariantCulture, out var type) || (type & security) == 0)
        {
            return new(InstallationStep.Groups, new(FindingLevel.Error, "NotAGroup", shown));
        }

        var members = Values(found, "member").Select(m => m.Split(',')[0][3..]).ToList();
        return new(InstallationStep.Groups, members.Count == 0
            ? new(FindingLevel.Good, "EmptyGroup", shown)
            : new(FindingLevel.Good, "KeptGroup", shown, members.Count,
                string.Join(", ", members.Take(MostMembers)) + (members.Count > MostMembers ? "…" : "")));
    }

    /// <summary>Creates a host record. With an alias, a browser can ask Kerberos for the name of the server instead.</summary>
    private Change PrepareAddress(string name, IPAddress address)
    {
        if (FindZone(name) is not { } zone)
        {
            return new(InstallationStep.Address, new(FindingLevel.Warning, "NoZone", name, address));
        }

        var host = name[..^(zone.Name.Length + 1)];
        var place = $"DC={host},{zone.Place}";
        var found = Read(place, "dnsRecord", "dNSTombstoned");
        var records = found is null || Text(found, "dNSTombstoned") == "TRUE" ? [] : AllBytes(found, "dnsRecord");
        if (records.Count > 0)
        {
            return new(InstallationStep.Address, records.TrueForAll(r => address.Equals(DirectoryFormats.ReadAddress(r)))
                ? new(FindingLevel.Good, "KeptAddress", name, address)
                : new(FindingLevel.Error, "OtherAddress", name, address));
        }

        return new(InstallationStep.Address, new(FindingLevel.Planned, "NewAddress", name, address), () =>
        {
            var serial = Read($"DC=@,{zone.Place}", "dnsRecord") is { } top
                ? AllBytes(top, "dnsRecord").Select(DirectoryFormats.ReadSerial).FirstOrDefault(s => s is not null) : null;
            var record = DirectoryFormats.AddressRecord(address, serial ?? 1);
            if (found is null)
            {
                Send(new AddRequest(place, new("objectClass", "dnsNode"), new("dnsRecord", record)));
                return;
            }

            // The record was removed a short time ago: its place still exists.
            var change = new ModifyRequest(found.DistinguishedName, DirectoryAttributeOperation.Replace, "dnsRecord", record);
            var alive = new DirectoryAttributeModification { Name = "dNSTombstoned", Operation = DirectoryAttributeOperation.Replace };
            alive.Add("FALSE");
            change.Modifications.Add(alive);
            Send(change);
        });
    }

    /// <summary>Finds the zone of a name among those that the directory holds. The closest one is the one that answers.</summary>
    private (string Name, string Place)? FindZone(string name)
    {
        string[] places =
        [
            $"CN=MicrosoftDNS,DC=DomainDnsZones,{_domain}", $"CN=MicrosoftDNS,DC=ForestDnsZones,{_forest}", $"CN=MicrosoftDNS,CN=System,{_domain}",
        ];
        for (var dot = name.IndexOf('.', StringComparison.Ordinal); dot > 0; dot = name.IndexOf('.', dot + 1))
        {
            var zone = name[(dot + 1)..];
            if (places.Select(p => $"DC={zone},{p}").FirstOrDefault(p => Read(p, "dc") is not null) is { } place)
            {
                return (zone, place);
            }
        }

        return null;
    }

    /// <summary>Identifiers of a computer and of its groups, which can be the ones that a gMSA lets in.</summary>
    private List<byte[]> Identities(string computer, byte[] identifier)
    {
        var account = Read(FindAccount(computer + "$", "cn")!.DistinguishedName, "tokenGroups");
        return [identifier, .. account is null ? [] : AllBytes(account, "tokenGroups")];
    }

    /// <summary>Place of the new accounts or groups. An administrator can have moved it, but its identifier stays.</summary>
    private string Container(string identifier)
    {
        var known = Values(Read(_domain, "wellKnownObjects", "otherWellKnownObjects")!, "wellKnownObjects", "otherWellKnownObjects");
        var prefix = $"B:32:{identifier}:";
        return known.First(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))[prefix.Length..];
    }

    private SearchResultEntry? FindAccount(string name, params string[] attributes) =>
        Find(_domain, $"(sAMAccountName={name})", attributes).SingleOrDefault();

    /// <summary>Reads one object, or gives <see langword="null"/> if it does not exist.</summary>
    private SearchResultEntry? Read(string place, params string[] attributes)
    {
        try
        {
            var answer = (SearchResponse)_connection.SendRequest(new SearchRequest(place, "(objectClass=*)", SearchScope.Base, attributes));
            return answer.Entries.Count == 0 ? null : answer.Entries[0];
        }
        catch (DirectoryOperationException e) when (e.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
        {
            return null;
        }
    }

    private List<SearchResultEntry> Find(string place, string filter, params string[] attributes)
    {
        var answer = (SearchResponse)_connection.SendRequest(new SearchRequest(place, filter, SearchScope.Subtree, attributes));
        return [.. answer.Entries.Cast<SearchResultEntry>()];
    }

    private void Send(DirectoryRequest request) => _connection.SendRequest(request);

    private static bool IsManaged(SearchResultEntry entry) => Values(entry, "objectClass").Contains(ManagedClass);

    /// <summary>A name without the domain in front.</summary>
    private static string ShortName(string name) => name[(name.IndexOf('\\', StringComparison.Ordinal) + 1)..];

    private static string? Text(SearchResultEntry entry, string attribute) => Values(entry, attribute).FirstOrDefault();

    private static List<string> Values(SearchResultEntry entry, params string[] attributes) =>
        [.. attributes.Where(entry.Attributes.Contains).SelectMany(a => entry.Attributes[a].GetValues(typeof(string)).Cast<string>())];

    private static byte[]? Bytes(SearchResultEntry entry, string attribute) => AllBytes(entry, attribute).FirstOrDefault();

    private static List<byte[]> AllBytes(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) ? [.. entry.Attributes[attribute].GetValues(typeof(byte[])).Cast<byte[]>()] : [];

    /// <summary>One line of the plan.</summary>
    /// <param name="Step">Step that does it.</param>
    /// <param name="Finding">What is shown.</param>
    /// <param name="Apply">Work, if there is some.</param>
    private sealed record Change(InstallationStep Step, Finding Finding, Action? Apply = null);
}

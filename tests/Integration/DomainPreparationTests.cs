//===============================================================================================================
// Name        : DomainPreparationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the assistant that prepares the domain.
// Description : The settings and the binary values are checked everywhere. The work needs a disposable domain, which Samba
//               provides on Linux: tests/domain.sh creates it.
// Usage       : bash tests/domain.sh, then AEGISEST_DOMAIN=127.0.0.1 dotnet run --project tests/Integration -- -class
//               AegisEST.Tests.Integration.DomainPreparationTests
//===============================================================================================================

using System.DirectoryServices.Protocols;
using System.Net;
using System.Text.Json.Nodes;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>From an empty domain to one that is ready, then what the assistant refuses to touch.</summary>
public sealed class DomainPreparationTests
{
    /// <summary>Account of the disposable domain that <c>tests/domain.sh</c> creates.</summary>
    private static readonly NetworkCredential Administrator = new("Administrator", "Disposable-1", "LAB");

    private static readonly string? Server = Environment.GetEnvironmentVariable("AEGISEST_DOMAIN");

    private static readonly DomainSettings Valid = new()
    {
        WebName = "pki-admin.lab.example.com",
        WebAddress = "192.0.2.10",
        EstServer = "EST1",
        AuthorityServer = "CA1",
    };

    [Fact]
    public void Usual_settings_are_accepted() =>
        Assert.Empty((Valid with { ReaderGroup = new(@"LAB\Équipe réseau", true) }).Check());

    [Theory]
    [InlineData("pki-admin", "WebName", "BadHostName")]
    [InlineData("pki-admin.example.com)(cn=*", "WebName", "BadHostName")]
    [InlineData("2001:db8::1", "WebAddress", "BadAddress")]
    [InlineData("10", "WebAddress", "BadAddress")]
    [InlineData("est1.example.com", "EstServer", "BadComputer")]
    [InlineData("a-name-of-16-char", "GatewayName", "BadManagedName")]
    [InlineData("EST-Control", "GatewayName", "SharedAccount")]
    [InlineData("a,cn=b", "ReaderGroup", "BadGroup")]
    [InlineData("", "ReaderGroup", "BadGroup")]
    public void Wrong_values_are_refused(string value, string setting, string problem)
    {
        var settings = setting switch
        {
            "WebName" => Valid with { WebName = value },
            "WebAddress" => Valid with { WebAddress = value },
            "EstServer" => Valid with { EstServer = value },
            "GatewayName" => Valid with { GatewayName = value },
            _ => Valid with { ReaderGroup = new(value, false) },
        };
        var found = Assert.Single(settings.Check());
        Assert.Equal((setting, problem), (found.Setting, found.Text));
    }

    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("127.0.0.1 2001:db8::1 169.254.7.7 192.0.2.10", "192.0.2.10")]
    [InlineData("192.0.2.10 198.51.100.4*", "198.51.100.4")]
    [InlineData("192.0.2.10 198.51.100.4", "")]
    [InlineData("192.0.2.10* 198.51.100.4*", "")]
    [InlineData("169.254.7.7", "")]
    public void Address_of_the_server_is_only_proposed_without_a_doubt(string addresses, string expected) =>
        // The star marks the address of a card with a gateway.
        Assert.Equal(expected, LocalAddress.Choose(addresses.Split(' ').Select(a => (IPAddress.Parse(a.TrimEnd('*')), a.EndsWith('*')))));

    [Fact]
    public void Dns_record_has_the_form_of_the_directory()
    {
        var record = DirectoryFormats.AddressRecord(IPAddress.Parse("192.0.2.10"), 0x01020304);
        Assert.Equal("0400010005F00000" + "04030201" + "00000E10" + "0000000000000000" + "C000020A", Convert.ToHexString(record));
        Assert.Equal(IPAddress.Parse("192.0.2.10"), DirectoryFormats.ReadAddress(record));
    }

    [Fact]
    public void List_of_computers_grows_and_keeps_the_previous_ones()
    {
        byte[] first = [1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0];
        byte[] second = [1, 1, 0, 0, 0, 0, 0, 5, 8, 0, 0, 0];
        var one = DirectoryFormats.Allow(null, first);
        Assert.False(DirectoryFormats.Allows(one, [second]));
        var both = DirectoryFormats.Allow(one, second);
        Assert.True(DirectoryFormats.Allows(both, [first]));
        Assert.True(DirectoryFormats.Allows(both, [second]));
        if (OperatingSystem.IsWindows())
        {
            // Windows reads it in the same way.
            Assert.Equal(
                "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-7)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-8)",
                new System.Security.AccessControl.RawSecurityDescriptor(both, 0).GetSddlForm(System.Security.AccessControl.AccessControlSections.All)
                    .Replace(";;;AN)", ";;;S-1-5-7)", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Domain_is_prepared_once_and_nothing_else_is_touched()
    {
        Assert.SkipUnless(Server is not null, "Needs a disposable domain.");
        using var connection = Connect();
        var domain = "DC=lab,DC=example,DC=com";
        foreach (var computer in new[] { "EST1", "CA1", "EST2" })
        {
            connection.SendRequest(new AddRequest(
                $"CN={computer},CN=Computers,{domain}", new("objectClass", "computer"), new("sAMAccountName", computer + "$"),
                new DirectoryAttribute("userAccountControl", "4096")));
        }

        // The domain computes no password without this key, and then refuses the accounts.
        Assert.Contains(DomainPreparation.Check(Open, Valid), f => f is { Level: FindingLevel.Error, Text: "NoKdsKey" });
        connection.SendRequest(new AddRequest(
            $"CN=5b2c2f0e-0000-4000-8000-000000000001,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,{domain}",
            new("objectClass", "msKds-ProvRootKey"), new("msKds-Version", "1"), new("msKds-KDFAlgorithmID", "SP800_108_CTR_HMAC"),
            new("msKds-SecretAgreementAlgorithmID", "DH"), new("msKds-PublicKeyLength", "2048"), new("msKds-PrivateKeyLength", "512"),
            new("msKds-DomainID", $"OU=Domain Controllers,{domain}"), new("msKds-UseStartTime", "134000000000000000"),
            new("msKds-CreateTime", "134000000000000000"), new DirectoryAttribute("msKds-RootKeyData", new byte[64])));

        // An existing group with a member, which will be shown.
        connection.SendRequest(new AddRequest($"CN=Network team,CN=Users,{domain}", new("objectClass", "group"), new("sAMAccountName", "Network team"),
            new DirectoryAttribute("member", $"CN=Administrator,CN=Users,{domain}")));
        var settings = Valid with { OperatorGroup = new(@"LAB\Network team", true) };

        using var preparation = Open();
        Assert.Equal(("lab.example.com", "LAB"), (preparation.DnsDomain, preparation.ShortDomain));
        var plan = preparation.Plan(settings);
        Assert.DoesNotContain(plan, f => f.Level == FindingLevel.Error);
        Assert.Equal(
            ["NewAccount", "NewAccount", "NewAccount", "NewPrincipal", "NewGroup", "NewGroup", "NewAddress"],
            plan.Where(f => f.Level == FindingLevel.Planned).Select(f => f.Text));
        Assert.Equal([@"LAB\Network team", 1, "Administrator"], plan.Single(f => f.Text == "KeptGroup").Values);

        // The plan alone changes nothing.
        Assert.Equal(plan.Select(f => f.Text), preparation.Plan(settings).Select(f => f.Text));

        // Without a window: a check announces the changes, a first run makes them, and a second one has nothing to do.
        Assert.Equal((0, true), await Unattend("--check"));
        Assert.Equal(plan.Select(f => f.Text), preparation.Plan(settings).Select(f => f.Text));
        Assert.Equal((0, true), await Unattend());
        Assert.Equal((0, false), await Unattend());
        Assert.DoesNotContain(preparation.Plan(settings), f => f.Level is FindingLevel.Planned or FindingLevel.Error);

        var control = Assert.Single(Search(connection, "(sAMAccountName=est-control$)"));
        Assert.Equal("est-control.lab.example.com", control.Attributes["dNSHostName"][0]);
        Assert.Equal("HTTP/pki-admin.lab.example.com", control.Attributes["servicePrincipalName"][0]);

        // Another server gets the accounts too, without taking them from the first one.
        var second = settings with { EstServer = "EST2" };
        Assert.Equal(["ExtendedAccount", "ExtendedAccount"], Planned(second));
        await DomainPreparation.ApplyAsync(Open, second, new Progress<InstallationStep>());
        Assert.Empty(Planned(second));
        Assert.Empty(Planned(settings));

        // What belongs to something else is refused, and nothing is created then.
        Assert.Contains(preparation.Plan(settings with { ControlName = "est-other" }), f => f.Text == "TakenPrincipal");
        Assert.Contains(preparation.Plan(settings with { WebAddress = "192.0.2.11" }), f => f.Text == "OtherAddress");
        Assert.Contains(preparation.Plan(settings with { ReaderGroup = new("Missing", true) }), f => f.Text == "UnknownGroup");
        Assert.Contains(preparation.Plan(settings with { ReaderGroup = new("Administrator", true) }), f => f.Text == "NotAGroup");
        Assert.Contains(preparation.Plan(settings with { ReaderGroup = new(@"OTHER\Team", true) }), f => f.Text == "OtherDomain");
        Assert.Contains(preparation.Plan(settings with { WebName = "pki.example.net" }), f => f.Text == "NoZone");
        var wrong = settings with { EstServer = "MISSING", GatewayName = "est-new" };
        await Assert.ThrowsAsync<InstallationException>(() => DomainPreparation.ApplyAsync(Open, wrong, new Progress<InstallationStep>()));
        Assert.Empty(Search(connection, "(sAMAccountName=est-new$)"));

        // A user who may not create anything sees why, in the language of the window.
        var refused = await Assert.ThrowsAsync<InstallationException>(() => DomainPreparation.ApplyAsync(
            () => new(Connect(new("reader", "Disposable-2", "LAB"))), settings with { ReaderGroup = new("New readers", false) }, new Progress<InstallationStep>()));
        Assert.Equal((InstallationStep.Groups, Texts.Get("Error.AccessDenied")), (refused.Step, refused.Message));

        async Task<(int Exit, bool Changed)> Unattend(params string[] options)
        {
            var folder = Directory.CreateTempSubdirectory("aegisest-");
            try
            {
                var (file, report) = (Path.Combine(folder.FullName, "settings.json"), Path.Combine(folder.FullName, "report.json"));
                await File.WriteAllTextAsync(file, """
                    {
                      "role": "domain", "webName": "pki-admin.lab.example.com", "webAddress": "192.0.2.10", "estServer": "EST1",
                      "authorityServer": "CA1", "operatorGroup": { "name": "LAB\\Network team", "exists": true }
                    }
                    """, TestContext.Current.CancellationToken);
                var exit = await Unattended.RunAsync(["--unattended", file, "--report", report, .. options], TextWriter.Null, f => Unattended.Domain(
                    f, wanted => DomainPreparation.Check(Open, wanted), (wanted, progress) => DomainPreparation.ApplyAsync(Open, wanted, progress)));
                var content = JsonNode.Parse(await File.ReadAllTextAsync(report, TestContext.Current.CancellationToken))!;
                Assert.Equal((bool)content["changed"]! ? ["accounts", "principal", "groups", "address"] : [], content["changes"]!.AsArray().Select(c => (string?)c));
                return (exit, (bool)content["changed"]!);
            }
            finally
            {
                folder.Delete(recursive: true);
            }
        }

        IEnumerable<string> Planned(DomainSettings wanted) =>
            preparation.Plan(wanted).Where(f => f.Level == FindingLevel.Planned).Select(f => f.Text);
    }

    [Fact]
    public void Missing_domain_is_explained()
    {
        var found = Assert.Single(DomainPreparation.Check(() => throw new LdapException(81, "The LDAP server is unavailable."), Valid));
        Assert.Equal((FindingLevel.Error, "NoDomain"), (found.Level, found.Text));
    }

    [Fact]
    public async Task Computer_outside_a_domain_is_refused()
    {
        Assert.SkipUnless(
            OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("AEGISEST_DISPOSABLE_SERVER") is not null, "Needs a Windows server without a domain.");
        Assert.Equal("NoDomain", Assert.Single(DomainPreparation.Check(Valid)).Text);
        var refused = await Assert.ThrowsAsync<InstallationException>(() => DomainPreparation.ApplyAsync(Valid, new Progress<InstallationStep>()));
        Assert.Equal(InstallationStep.Accounts, refused.Step);
    }

    private static DomainPreparation Open() => new(Connect());

    private static List<SearchResultEntry> Search(LdapConnection connection, string filter) =>
        [.. ((SearchResponse)connection.SendRequest(new SearchRequest("DC=lab,DC=example,DC=com", filter, SearchScope.Subtree))).Entries
            .Cast<SearchResultEntry>()];

    /// <summary>Connects without encryption, which only this domain accepts. The assistant always encrypts.</summary>
    private static LdapConnection Connect(NetworkCredential? user = null)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(Server!), user ?? Administrator, AuthType.Basic);
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        connection.Bind();
        return connection;
    }
}

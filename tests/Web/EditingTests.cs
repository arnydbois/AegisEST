//===============================================================================================================
// Name        : EditingTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the forms.
// Description : Devices, authorizations, import and profiles, according to the role.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.EditingTests
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.Inventory;
using AegisEST.Tests.Unit;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>Forms that change the inventory.</summary>
public sealed class EditingTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Fact]
    public async Task Operator_adds_a_device_after_correcting_a_mistake()
    {
        var page = await _site.OpenAsync(chrome, "/devices");
        await page.GetByRole(AriaRole.Link, new() { Name = "Add a device" }).ClickAsync();
        await page.GetByLabel("Name", new() { Exact = true }).FillAsync("cam-lab-03");
        await page.GetByLabel("Profile", new() { Exact = true }).SelectOptionAsync("web");
        await page.GetByLabel("Accepted subjects").FillAsync("not a subject");
        await page.GetByLabel("DNS names").FillAsync("cam-lab-03.example.com\ncam.example.com\n");
        await page.GetByLabel("IP addresses").FillAsync("192.0.2.30");
        await page.GetByRole(AriaRole.Button, new() { Name = "Add the device" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("\"not a subject\" is not a valid subject.");
        Assert.DoesNotContain(_site.World.Store.Current.Devices.Values, d => d.Name == "cam-lab-03");

        await page.GetByLabel("Accepted subjects").FillAsync("O=Example, CN=cam-lab-03");
        await page.GetByRole(AriaRole.Button, new() { Name = "Add the device" }).ClickAsync();
        await Expect(page.Locator("h1")).ToContainTextAsync("cam-lab-03");
        var data = _site.World.Store.Current;
        var device = Assert.Single(data.Devices.Values, d => d.Name == "cam-lab-03");
        var allowed = AuthorizationSettings.From(data.DeviceProfiles[(device.Id, "web")]);
        Assert.Equal(["O=Example, CN=cam-lab-03"], allowed.Subjects);
        Assert.Equal(["cam-lab-03.example.com", "cam.example.com"], allowed.DnsNames);
        Assert.Equal(["192.0.2.30"], allowed.IpAddresses);
        Assert.True(allowed.RenewalAllowed);
    }

    [Fact]
    public async Task Mistakes_and_events_are_explained_in_French()
    {
        _site.World.Set(p => p with { DnsDomains = ["example.com"] });
        var page = await _site.OpenAsync(chrome, "/authorization?device=sw-lab-01&profile=web", language: "fr-FR");
        var names = page.GetByLabel("Noms DNS");
        await names.FillAsync("dc.other.example");
        await page.GetByRole(AriaRole.Button, new() { Name = "Enregistrer" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToHaveTextAsync(
            "Vérifiez votre saisie. sw-lab-01 : le nom dc.other.example n’est pas sous un domaine du profil web, qui accepte example.com.");

        await names.FillAsync("other.example.com");
        await page.GetByRole(AriaRole.Button, new() { Name = "Enregistrer" }).ClickAsync();
        await page.GetByRole(AriaRole.Link, new() { Name = "Historique" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Cell).Filter(new() { HasText = "noms other.example.com" })).ToContainTextAsync("renouvellement permis");

        // The word that the manual explains stays visible. What a person wrote is never translated.
        var device = _site.World.Device.Name;
        await _site.World.Store.TransactAsync(
            s =>
            {
                foreach (var (action, detail) in ((AuditAction, string)[])[
                    (AuditAction.CertificateRequested, "NamesNotAccepted"), (AuditAction.CertificateRequested, "SimpleReenroll"),
                    (AuditAction.DeviceBanned, "public key")])
                {
                    s.Record(new(DateTimeOffset.UtcNow, new(AuditAuthorKind.Device, device), action, AuditResult.Refused)
                    {
                        Device = device,
                        Detail = detail,
                    });
                }

                return 0;
            },
            TestContext.Current.CancellationToken);
        await page.ReloadAsync();
        foreach (var expected in (string[])["Noms non acceptés (NamesNotAccepted)", "Renouvellement (SimpleReenroll)", "public key"])
        {
            await Expect(page.GetByText(expected, new() { Exact = true })).ToBeVisibleAsync();
        }
    }

    [Fact]
    public async Task Operator_changes_what_a_device_may_request()
    {
        var id = _site.World.Device.Id;
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01&tab=identity");
        await page.GetByRole(AriaRole.Link, new() { Name = "Change the authorization web" }).ClickAsync();
        await Expect(page.GetByLabel("DNS names")).ToHaveValueAsync(World.Dns);
        await page.GetByLabel("The device may renew by itself").UncheckAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        // The title of the form also names the device. Only this link shows that the change is saved.
        await Expect(page.GetByRole(AriaRole.Link, new() { Name = "Add a profile" })).ToBeVisibleAsync();
        var allowed = _site.World.Store.Current.DeviceProfiles[(id, "web")];
        Assert.False(allowed.RenewalAllowed);
        Assert.Equal([World.Dns], AuthorizationSettings.From(allowed).DnsNames);

        await page.GetByRole(AriaRole.Link, new() { Name = "Add a profile" }).ClickAsync();
        await page.GetByLabel("Profile", new() { Exact = true }).SelectOptionAsync("dot1x");
        await page.GetByLabel("Accepted subjects").FillAsync("CN=sw-lab-01");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Remove the profile web" }).ClickAsync();
        await page.Locator("dialog").GetByRole(AriaRole.Button, new() { Name = "Remove the profile" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Remove the profile web" })).ToHaveCountAsync(0);
        Assert.Equal(["dot1x"], _site.World.Store.Current.DeviceProfiles.Keys.Where(k => k.Item1 == id).Select(k => k.Item2));
    }

    [Fact]
    public async Task Operator_imports_the_devices_of_a_file()
    {
        var content = """
            {
              "profiles": [{ "name": "ignored", "authorityFiles": ["ca.pem"] }],
              "devices": [
                { "name": "sw-lab-01" },
                { "name": "sw-lab-10", "profiles": [{ "profile": "web", "subjects": ["CN=sw-lab-10"] }] }
              ]
            }
            """u8.ToArray();
        var page = await _site.OpenAsync(chrome, "/import");
        await page.GetByLabel("File").SetInputFilesAsync(new FilePayload { Name = "wrong.json", MimeType = "application/json", Buffer = "[1"u8.ToArray() });
        await page.GetByRole(AriaRole.Button, new() { Name = "Import the devices" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("This file does not contain a list of devices");

        await page.GetByLabel("File").SetInputFilesAsync(new FilePayload { Name = "devices.json", MimeType = "application/json", Buffer = content });
        await page.GetByRole(AriaRole.Button, new() { Name = "Import the devices" }).ClickAsync();
        await Expect(page.GetByText("Added: 1. Changed: 0. Unchanged: 1.")).ToBeVisibleAsync();
        Assert.Contains(_site.World.Store.Current.Devices.Values, d => d.Name == "sw-lab-10");
        Assert.DoesNotContain("ignored", _site.World.Store.Current.Profiles.Keys);
    }

    [Fact]
    public async Task Administrator_creates_a_profile()
    {
        var page = await _site.OpenAsync(chrome, "/profiles", "administrator");
        await page.GetByRole(AriaRole.Link, new() { Name = "Create a profile" }).ClickAsync();
        await page.GetByLabel("Name", new() { Exact = true }).FillAsync("dot1x");
        await page.GetByLabel("Template at the authority").FillAsync("LabCamera");
        await page.GetByLabel("Certificates of the authorities").FillAsync(
            string.Join('\n', _site.World.Authority.Chain.Select(c => PemEncoding.WriteString("CERTIFICATE", c))));
        await page.GetByLabel("EST labels").FillAsync("web");
        await page.GetByLabel("TLS server").UncheckAsync();
        await page.GetByLabel("Maximum validity").FillAsync("400");
        await page.GetByLabel("Same key at renewal").SelectOptionAsync("allowedUntilAge");
        await page.GetByLabel("Maximum age of the key").FillAsync("800");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("A profile already has this name");
        Assert.Equal("LabDot1x", _site.World.Store.Current.Profiles["dot1x"].AuthorityProfile);

        await page.GetByLabel("Name", new() { Exact = true }).FillAsync("camera");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("The label web already selects the profile web");

        await page.GetByLabel("EST labels").FillAsync("camera\nvideo");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Heading, new() { Name = "camera" })).ToBeVisibleAsync();
        var data = _site.World.Store.Current;
        var profile = data.Profiles["camera"];
        Assert.Equal("LabCamera", profile.AuthorityProfile);
        Assert.Equal(_site.World.Authority.Chain, profile.Authorities);
        Assert.Equal(["1.3.6.1.5.5.7.3.2"], profile.ExtendedKeyUsages);
        Assert.Equal((400, KeyReuse.AllowedUntilAge, 800), (profile.MaximumValidity.Days, profile.KeyReuse, profile.MaximumKeyAge.Days));
        Assert.Equal(["camera", "video"], data.Labels.Where(l => l.Value == "camera").Select(l => l.Key).Order());
    }

    [Fact]
    public async Task Domains_of_a_profile_limit_the_names_that_an_operator_gives()
    {
        var page = await _site.OpenAsync(chrome, "/profile?name=web", "administrator");
        await page.GetByLabel("Accepted domains").FillAsync("lab.example\nexample.com");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.GetByText("lab.example, example.com")).ToBeVisibleAsync();
        Assert.Equal(["lab.example", "example.com"], _site.World.Store.Current.Profiles["web"].DnsDomains);

        page = await _site.OpenAsync(chrome, "/authorization?device=sw-lab-01&profile=web");
        await Expect(page.GetByText("With this profile, the names must be below: lab.example, example.com")).ToBeVisibleAsync();
        await page.GetByLabel("DNS names").FillAsync("dc.other.example");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("dc.other.example");
    }

    [Fact]
    public async Task Saving_a_profile_without_changing_it_changes_nothing()
    {
        string[] usages = ["1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.10.3.4"];
        _site.World.Set(p => p with
        {
            ExtendedKeyUsages = usages,
            RequestPolicy = p.RequestPolicy with { ExtendedKeyUsages = usages },
            KeyReuse = KeyReuse.AllowedUntilAge,
            MaximumKeyAge = TimeSpan.FromDays(50),
            MaximumValidity = TimeSpan.FromDays(40),
            ChannelBindingRequired = true,
            DnsDomains = ["example.com", "lab.example"],
        });
        var page = await _site.OpenAsync(chrome, "/profile?name=web", "administrator");
        await page.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(page.Locator("h1")).ToHaveTextAsync("Profiles");
        Assert.DoesNotContain(_site.World.Store.Current.Events, e => e.Author.Name == "certificate:administrator");
    }

    [Fact]
    public async Task Certificate_of_the_root_can_be_copied_and_downloaded_to_configure_a_device()
    {
        var root = PemEncoding.WriteString("CERTIFICATE", _site.World.Authority.Chain[^1]) + "\n";
        var page = await _site.OpenAsync(chrome, "/profiles", "reader");
        await page.Context.GrantPermissionsAsync(["clipboard-read", "clipboard-write"]);
        var card = page.Locator("section.card").Filter(new() { Has = page.GetByRole(AriaRole.Heading, new() { Name = "web" }) });
        var authority = card.Locator(".authority").Filter(new() { HasText = "Root to import in the devices" });
        await Expect(authority).ToHaveCountAsync(1);
        using var certificate = X509CertificateLoader.LoadCertificate(_site.World.Authority.Chain[^1]);
        await Expect(authority).ToContainTextAsync("SHA-1 " + certificate.Thumbprint);

        await authority.GetByRole(AriaRole.Button, new() { Name = "Copy" }).ClickAsync();
        await Expect(authority.Locator("[aria-live]")).ToHaveTextAsync("Certificate copied.");
        Assert.Equal(root, (await page.EvaluateAsync<string>("navigator.clipboard.readText()")).ReplaceLineEndings("\n"));

        var download = await page.RunAndWaitForDownloadAsync(
            () => authority.GetByRole(AriaRole.Link, new() { Name = "Download" }).ClickAsync());
        Assert.Equal("root.pem", download.SuggestedFilename);
        Assert.Equal(root, await File.ReadAllTextAsync((await download.PathAsync())!, TestContext.Current.CancellationToken));
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Whole_chain_can_be_copied_and_downloaded_in_one_file()
    {
        // Some devices only take the root and the subordinate authority together.
        Assert.True(_site.World.Authority.Chain.Count > 1);
        var pem = string.Concat(_site.World.Authority.Chain.Select(c => PemEncoding.WriteString("CERTIFICATE", c) + "\n"));
        var page = await _site.OpenAsync(chrome, "/profiles", "reader");
        await page.Context.GrantPermissionsAsync(["clipboard-read", "clipboard-write"]);
        var card = page.Locator("section.card").Filter(new() { Has = page.GetByRole(AriaRole.Heading, new() { Name = "web" }) });
        var chain = card.Locator(".authority").Filter(new() { HasText = "Whole chain" });

        await chain.GetByRole(AriaRole.Button, new() { Name = "Copy the whole chain of web" }).ClickAsync();
        await Expect(chain.Locator("[aria-live]")).ToHaveTextAsync("Chain copied.");
        Assert.Equal(pem, (await page.EvaluateAsync<string>("navigator.clipboard.readText()")).ReplaceLineEndings("\n"));

        var download = await page.RunAndWaitForDownloadAsync(
            () => chain.GetByRole(AriaRole.Link, new() { Name = "Download the whole chain of web" }).ClickAsync());
        Assert.Equal("chain.pem", download.SuggestedFilename);
        Assert.Equal(pem, await File.ReadAllTextAsync((await download.PathAsync())!, TestContext.Current.CancellationToken));
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Refused_copy_of_a_certificate_says_what_to_do()
    {
        var page = await _site.OpenAsync(chrome, "/profiles", "reader");
        await page.EvaluateAsync("() => { navigator.clipboard.writeText = () => Promise.reject(new Error('refused')); }");
        var authority = page.Locator(".authority").First;
        await authority.GetByRole(AriaRole.Button, new() { Name = "Copy" }).ClickAsync();
        await Expect(authority.Locator("[aria-live]")).ToHaveTextAsync("The browser refused the copy. Download the certificate instead.");
    }

    [Fact]
    public async Task Administrator_downloads_a_backup()
    {
        var page = await _site.OpenAsync(chrome, "/backup", "administrator");
        var download = await page.RunAndWaitForDownloadAsync(
            () => page.GetByRole(AriaRole.Button, new() { Name = "Download a backup" }).ClickAsync());
        Assert.Matches("^aegisest-[0-9]{14}\\.db$", download.SuggestedFilename);
        Assert.StartsWith("SQLite format 3", await File.ReadAllTextAsync((await download.PathAsync())!, TestContext.Current.CancellationToken), StringComparison.Ordinal);
        await Expect(page.GetByText("The backup was downloaded.")).ToBeVisibleAsync();
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Only_an_administrator_is_offered_a_backup()
    {
        var page = await _site.OpenAsync(chrome, "/backup", "operator");
        await Expect(page.GetByText("Only an administrator")).ToBeVisibleAsync();
        await Expect(page.Locator("main button")).ToHaveCountAsync(0);
    }

    [Fact]
    public async Task Audit_log_is_checked_and_exported_from_its_page()
    {
        var page = await _site.OpenAsync(chrome, "/audit", "reader");
        await page.GetByRole(AriaRole.Button, new() { Name = "Check the log" }).ClickAsync();
        await Expect(page.GetByText("The log is intact")).ToBeVisibleAsync();
        var download = await page.RunAndWaitForDownloadAsync(
            () => page.GetByRole(AriaRole.Button, new() { Name = "Export the log" }).ClickAsync());
        Assert.EndsWith(".jsonl", download.SuggestedFilename, StringComparison.Ordinal);
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Administrator_restarts_the_services()
    {
        var page = await _site.OpenAsync(chrome, "/services", "administrator");
        var gateway = page.Locator("section.card").Filter(new() { HasText = "EST gateway" });
        await Expect(gateway.Locator(".pill")).ToHaveTextAsync("Stopped");
        await gateway.GetByRole(AriaRole.Button).ClickAsync();
        Assert.Empty(_site.Services.Restarted);
        await page.GetByRole(AriaRole.Dialog).GetByRole(AriaRole.Button, new() { Name = "Start" }).ClickAsync();
        await Expect(gateway.Locator(".pill")).ToHaveTextAsync("Running");

        // The interface waits for the program that serves it.
        await page.Locator("section.card").Filter(new() { HasText = "Control program" }).GetByRole(AriaRole.Button).ClickAsync();
        await page.GetByRole(AriaRole.Dialog).GetByRole(AriaRole.Button, new() { Name = "Restart" }).ClickAsync();
        await Expect(page.GetByText("AegisEST is restarting.")).ToBeVisibleAsync();
        await Expect(page.GetByText("AegisEST is restarting.")).ToHaveCountAsync(0);
        Assert.Equal([ManagedService.Gateway, ManagedService.Control], _site.Services.Restarted);
        Assert.Empty(_site.Errors);
    }

    [Theory]
    [InlineData("operator", true, 0)]
    [InlineData("administrator", false, 2)]
    public async Task Services_that_cannot_be_restarted_have_no_button(string role, bool allowed, int explanations)
    {
        _site.Services.Allowed = allowed;
        var page = await _site.OpenAsync(chrome, "/services", role);
        await Expect(page.Locator("section.card")).ToHaveCountAsync(2);
        await Expect(page.Locator("section.card button")).ToHaveCountAsync(0);
        await Expect(page.GetByText("Windows does not allow AegisEST")).ToHaveCountAsync(explanations);
    }

    [Theory]
    [InlineData("reader")]
    [InlineData("operator")]
    [InlineData("administrator")]
    public async Task Each_role_sees_only_what_it_can_change(string role)
    {
        var page = await _site.OpenAsync(chrome, "/devices", role);
        await Expect(page.Locator("tbody tr")).ToHaveCountAsync(2);
        await Expect(page.GetByRole(AriaRole.Link, new() { Name = "Add a device" })).ToHaveCountAsync(role == "operator" ? 1 : 0);
        await page.GotoAsync(new Uri(_site.Address, "/profiles").AbsoluteUri);
        await Expect(page.Locator("section.card")).ToHaveCountAsync(2);
        await Expect(page.GetByRole(AriaRole.Link, new() { Name = "Change the profile" })).ToHaveCountAsync(role == "administrator" ? 2 : 0);
        await page.GotoAsync(new Uri(_site.Address, "/new-device").AbsoluteUri);
        await Expect(page.GetByRole(AriaRole.Alert)).ToHaveCountAsync(role == "operator" ? 0 : 1);
        await Expect(page.Locator("form")).ToHaveCountAsync(role == "operator" ? 1 : 0);
    }
}

//===============================================================================================================
// Name        : DevicePageTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the page of a device.
// Description : Bans, enrollment code, changes made by someone else, and roles.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.DevicePageTests
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Inventory;
using AegisEST.Tests.Unit;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>The page of a device, and what an operator can do there.</summary>
public sealed class DevicePageTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    private Device Device => _site.World.Store.Current.Devices[_site.World.Device.Id];

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Fact]
    public async Task Operator_bans_a_device_and_lifts_the_ban()
    {
        using var key = World.NewKey();
        await _site.World.Enroll(key);
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01");
        await page.GetByRole(AriaRole.Button, new() { Name = "Ban", Exact = true }).ClickAsync();
        var confirm = page.GetByRole(AriaRole.Button, new() { Name = "Ban the device" });
        await Expect(confirm).ToBeDisabledAsync();
        await page.GetByLabel("Reason (required)").FillAsync("stolen <img src=x onerror=alert(1)>");
        await confirm.ClickAsync();
        await Expect(page.GetByText("Banned: stolen <img src=x onerror=alert(1)>")).ToBeVisibleAsync();
        await Expect(page.GetByText("Revocation in progress")).ToBeVisibleAsync();
        await Tab(page, "History").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Rowheader, new() { Name = "Device banned" })).ToBeVisibleAsync();
        Assert.Equal(DeviceState.Banned, Device.State);
        var recorded = _site.World.Store.Current.Events.Single(e => e.Action == AuditAction.DeviceBanned);
        Assert.Equal("certificate:operator", recorded.Author.Name);

        await page.GetByRole(AriaRole.Button, new() { Name = "Lift the ban" }).ClickAsync();
        await page.Locator("dialog").GetByRole(AriaRole.Button, new() { Name = "Lift the ban" }).ClickAsync();
        await Expect(page.GetByText("This device must enroll again")).ToBeVisibleAsync();
        Assert.Equal(DeviceState.Authorized, Device.State);
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Operator_disables_and_enables_a_device()
    {
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01");
        await page.GetByRole(AriaRole.Button, new() { Name = "Disable" }).ClickAsync();
        await page.Keyboard.PressAsync("Escape");
        await Expect(page.Locator("dialog")).ToHaveCountAsync(0);
        Assert.Equal(DeviceState.Authorized, Device.State);

        await page.GetByRole(AriaRole.Button, new() { Name = "Disable" }).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Disable the device" }).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Enable" }).ClickAsync();
        Assert.Equal(DeviceState.Disabled, Device.State);
        await page.GetByRole(AriaRole.Button, new() { Name = "Enable the device" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Disable" })).ToBeVisibleAsync();
        Assert.Equal(DeviceState.Authorized, Device.State);
    }

    [Fact]
    public async Task Code_is_shown_once_and_works()
    {
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01");
        await page.GetByRole(AriaRole.Button, new() { Name = "Open an enrollment" }).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Create the code" }).ClickAsync();
        var code = await page.Locator("#code").InnerTextAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "I have copied the code" }).ClickAsync();
        await Expect(page.GetByText("An enrollment is open for the profile web")).ToBeVisibleAsync();
        Assert.DoesNotContain(code, await page.ContentAsync(), StringComparison.Ordinal);

        using var key = World.NewKey();
        var request = World.Request(key);
        await _site.World.Submit(await _site.World.BeginEnroll(code, request), request);
        await page.ReloadAsync();
        await Expect(page.Locator(".cert")).ToContainTextAsync("Active");
    }

    /// <summary>A certificate can last a few hours: its dates are not enough.</summary>
    [Fact]
    public async Task Certificate_shows_its_hours_and_its_content()
    {
        using var key = World.NewKey();
        await _site.World.Enroll(key);
        var stored = Assert.Single(_site.World.Store.Current.Certificates.Values);
        using var issued = X509CertificateLoader.LoadCertificate(stored.Der);
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01", "reader", "fr-FR");
        var card = page.Locator(".cert");
        await Expect(card.Locator(".life")).ToContainTextAsync(Hour(stored.NotBefore));
        await Expect(card.Locator(".life strong")).ToHaveTextAsync(Hour(stored.NotAfter));

        var content = card.Locator("details");
        await Expect(content.GetByText("SHA-256")).ToBeHiddenAsync();
        await content.GetByText("Contenu du certificat").ClickAsync();
        await Expect(content).ToContainTextAsync(issued.SubjectName.Decode(X500DistinguishedNameFlags.None));
        await Expect(content).ToContainTextAsync(issued.IssuerName.Decode(X500DistinguishedNameFlags.None));
        await Expect(content).ToContainTextAsync("sw-lab-01.example.com");
        await Expect(content).ToContainTextAsync($"SHA-1 {issued.Thumbprint}");
        await Expect(content).ToContainTextAsync($"SHA-256 {issued.GetCertHashString(HashAlgorithmName.SHA256)}");
        var download = await page.RunAndWaitForDownloadAsync(
            () => content.GetByRole(AriaRole.Link, new() { Name = "Télécharger" }).ClickAsync());
        Assert.Equal("sw-lab-01.pem", download.SuggestedFilename);
        Assert.Equal(issued.ExportCertificatePem() + "\n", await File.ReadAllTextAsync(await download.PathAsync(), TestContext.Current.CancellationToken));
        Assert.Empty(_site.Errors);

        // The browser of the tests is in Paris.
        static string Hour(DateTimeOffset at) => TimeZoneInfo.ConvertTimeBySystemTimeZoneId(at, "Europe/Paris").ToString("dd/MM/yyyy HH:mm", CultureInfo.InvariantCulture);
    }

    /// <summary>A device keeps years of certificates. Only those that still matter are shown first.</summary>
    [Fact]
    public async Task Tabs_split_the_page_of_a_device()
    {
        var world = _site.World;
        var now = world.Clock.Now;
        using var oldKey = World.NewKey();
        using var key = World.NewKey();
        world.Authority.Validity = TimeSpan.FromHours(4);
        world.Clock.Now = now.AddDays(-2);
        await world.Enroll(oldKey);
        world.Clock.Now = now;
        world.Authority.Validity = TimeSpan.FromDays(365);
        await world.Enroll(key);
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01", language: "fr-FR");
        await Expect(page.Locator(".cert .pill")).ToHaveTextAsync(["Actif"]);
        await Expect(Tab(page, "Certificats")).ToHaveAttributeAsync("aria-current", "page");
        await Expect(page.GetByText("Sujets acceptés")).ToHaveCountAsync(0);

        await Tab(page, "Anciens certificats (1)").ClickAsync();
        await Expect(page.Locator(".cert .pill")).ToHaveTextAsync(["Expiré"]);
        await Tab(page, "Identité autorisée").ClickAsync();
        await Expect(page.GetByText("Sujets acceptés")).ToBeVisibleAsync();
        await Expect(page.Locator(".cert")).ToHaveCountAsync(0);
        await Tab(page, "Historique").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Table)).ToBeVisibleAsync();

        // The address holds the tab: F5 and the button "Back" of the browser keep their usual meaning.
        await page.ReloadAsync();
        await Expect(page.GetByRole(AriaRole.Table)).ToBeVisibleAsync();
        await page.GoBackAsync();
        await Expect(page.GetByText("Sujets acceptés")).ToBeVisibleAsync();
        Assert.Empty(_site.Errors);
    }

    /// <summary>Without a valid certificate, the page must say so, and not look like that of a new device.</summary>
    [Fact]
    public async Task Device_with_only_old_certificates_says_so()
    {
        var world = _site.World;
        var now = world.Clock.Now;
        using var key = World.NewKey();
        world.Authority.Validity = TimeSpan.FromHours(4);
        world.Clock.Now = now.AddDays(-2);
        await world.Enroll(key);
        world.Clock.Now = now;
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01");
        await Expect(page.GetByText("No valid certificate any more")).ToBeVisibleAsync();
        await Expect(page.Locator(".cert")).ToHaveCountAsync(0);
    }

    [Fact]
    public async Task Change_made_elsewhere_is_explained()
    {
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01", language: "fr-FR");
        await page.GetByRole(AriaRole.Button, new() { Name = "Désactiver" }).ClickAsync();
        _site.World.Set(d => d with { State = DeviceState.Banned, StateReason = "x" });
        await page.GetByRole(AriaRole.Button, new() { Name = "Désactiver l’équipement" }).ClickAsync();
        await Expect(page.Locator("dialog").GetByRole(AriaRole.Alert)).ToContainTextAsync("L’état de l’équipement a changé");
        Assert.Equal(DeviceState.Banned, Device.State);
    }

    [Fact]
    public async Task Page_left_during_an_action_does_not_stop_the_interface()
    {
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01");
        var held = new TaskCompletionSource<IRoute>();
        await page.RouteAsync("**/disable", held.SetResult);
        await page.GetByRole(AriaRole.Button, new() { Name = "Disable" }).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Disable the device" }).ClickAsync();
        var route = await held.Task;
        await page.Keyboard.PressAsync("Escape");
        await page.GetByRole(AriaRole.Link, new() { Name = "Back to the inventory" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Heading, new() { Name = "Inventory" })).ToBeVisibleAsync();

        var answered = page.WaitForResponseAsync("**/disable");
        await route.ContinueAsync();
        await answered;
        await page.GetByRole(AriaRole.Link, new() { Name = "sw-lab-01" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Enable" })).ToBeVisibleAsync();
        await Expect(page.Locator("#blazor-error-ui")).ToBeHiddenAsync();
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Reader_sees_no_action()
    {
        var page = await _site.OpenAsync(chrome, "/device?name=sw-lab-01&tab=identity", "reader");
        await Expect(page.GetByText("Accepted subjects")).ToBeVisibleAsync();
        await Expect(page.Locator("main").GetByRole(AriaRole.Button)).ToHaveCountAsync(0);
    }

    private static ILocator Tab(IPage page, string name) =>
        page.Locator(".tabs").GetByRole(AriaRole.Link, new() { Name = name, Exact = true });
}

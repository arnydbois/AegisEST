//===============================================================================================================
// Name        : SettingsPageTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks the page of the settings, in a real browser.
// Description : An administrator changes each setting and reads why a value is refused. The others only read.
// Usage       : dotnet test --project tests/Web
//===============================================================================================================

using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>Settings, seen by each role.</summary>
public sealed class SettingsPageTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Fact]
    public async Task Administrator_changes_the_crls()
    {
        var page = await _site.OpenAsync(chrome, "/settings", "administrator");
        await Expect(page.GetByText("A change waits")).ToHaveCountAsync(0);
        var dialog = await OpenAsync(page, "Addresses of the CRLs");
        await Expect(dialog.GetByLabel("Complete CRLs")).ToHaveValueAsync(Site.CrlAddress);
        await dialog.GetByLabel("Complete CRLs").FillAsync(Site.CrlAddress + "\nhttp://pki.example.com/new.crl\n");
        await dialog.GetByLabel("Delta CRLs").FillAsync(Site.DeltaCrlAddress);

        // What was written stays after a refusal, and its reason is shown.
        _site.Settings.Failure = "http://pki.example.com/new.crl: not found";
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(dialog.GetByRole(AriaRole.Alert)).ToContainTextAsync("Nothing was changed. http://pki.example.com/new.crl: not found");
        _site.Settings.Failure = null;
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(dialog).ToHaveCountAsync(0);
        await Expect(page.GetByText("The setting is saved.")).ToBeVisibleAsync();
        await Expect(Card(page, "Addresses of the CRLs")).ToContainTextAsync("http://pki.example.com/new.crl");
        await Expect(Card(page, "Addresses of the CRLs")).ToContainTextAsync(Site.DeltaCrlAddress);
        await Expect(Card(page, "Addresses of the CRLs")).ToContainTextAsync("Changed in this page");
        await page.GetByRole(AriaRole.Link, new() { Name = "Restart it" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Heading, new() { Name = "Services", Exact = true })).ToBeVisibleAsync();
        Assert.DoesNotContain(_site.Errors, e => !e.Contains("409", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Administrator_chooses_how_the_syslog_server_is_recognized()
    {
        var page = await _site.OpenAsync(chrome, "/settings", "administrator");
        var fingerprint = "sha-256:" + new string('0', 64);
        var dialog = await OpenAsync(page, "Syslog server");
        await dialog.GetByLabel("Server", new() { Exact = true }).FillAsync("syslog.example.com");
        await dialog.GetByLabel("recognized by").SelectOptionAsync("fingerprint");
        await dialog.GetByLabel("Fingerprint", new() { Exact = true }).FillAsync(fingerprint);
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(Card(page, "Syslog server")).ToContainTextAsync("syslog.example.com");
        await Expect(Card(page, "Syslog server")).ToContainTextAsync(fingerprint);

        // The fingerprint that the form no longer shows is not sent.
        dialog = await OpenAsync(page, "Syslog server");
        await dialog.GetByLabel("recognized by").SelectOptionAsync("system");
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(Card(page, "Syslog server")).ToContainTextAsync("The authorities that Windows trusts");

        dialog = await OpenAsync(page, "Syslog server");
        await dialog.GetByLabel("Server", new() { Exact = true }).FillAsync("");
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Save" }).ClickAsync();
        await Expect(Card(page, "Syslog server").Locator("dd").First).ToHaveTextAsync("None");
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Administrator_changes_the_retention_in_French()
    {
        var page = await _site.OpenAsync(chrome, "/settings", "administrator", "fr-FR");
        await Expect(Card(page, "Conservation du journal")).ToContainTextAsync("365 jours");
        await page.GetByRole(AriaRole.Button, new() { Name = "Modifier : Conservation du journal d’audit" }).ClickAsync();
        await page.GetByRole(AriaRole.Dialog).GetByLabel("Jours").FillAsync("");
        await page.GetByRole(AriaRole.Dialog).GetByRole(AriaRole.Button, new() { Name = "Enregistrer" }).ClickAsync();
        await Expect(Card(page, "Conservation du journal")).ToContainTextAsync("Sans limite");
        await Expect(Card(page, "Conservation du journal")).ToContainTextAsync("Après redémarrage");
        Assert.Empty(_site.Errors);
    }

    [Theory]
    [InlineData("reader")]
    [InlineData("operator")]
    public async Task Others_only_read(string role)
    {
        var page = await _site.OpenAsync(chrome, "/settings", role);
        await Expect(page.Locator("section.card")).ToHaveCountAsync(4);
        await Expect(page.Locator("main button")).ToHaveCountAsync(0);
        await Expect(Card(page, "Set on the server")).ToContainTextAsync(@"EXAMPLE\pki-administrators");
    }

    private static ILocator Card(IPage page, string title) => page.Locator("section.card").Filter(new() { HasText = title });

    /// <summary>Opens the form of a setting.</summary>
    private static async Task<ILocator> OpenAsync(IPage page, string title)
    {
        await page.GetByRole(AriaRole.Button, new() { Name = "Change: " + title }).ClickAsync();
        return page.GetByRole(AriaRole.Dialog);
    }
}

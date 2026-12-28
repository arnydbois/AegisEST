//===============================================================================================================
// Name        : InterfaceTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the interface as a whole.
// Description : Languages, themes, navigation, search, and files that need no identity.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.InterfaceTests
//===============================================================================================================

using System.Net;
using AegisEST.API;
using AegisEST.Inventory;
using AegisEST.Tests.Unit;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>The interface as published, in a real browser.</summary>
public sealed class InterfaceTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Theory]
    [InlineData("en-US", "en", "Dashboard")]
    [InlineData("fr-FR", "fr", "Tableau de bord")]
    [InlineData("de-DE", "en", "Dashboard")]
    public async Task Every_page_is_shown_in_the_language_of_the_browser(string browser, string expected, string title)
    {
        using var key = World.NewKey();
        await _site.World.Enroll(key);
        var page = await _site.OpenAsync(chrome, identity: "both", language: browser);
        await Expect(page.Locator("h1")).ToHaveTextAsync(title);
        await Expect(page.Locator("html")).ToHaveAttributeAsync("lang", expected);
        foreach (var path in WebInterface.Pages)
        {
            await page.GotoAsync(new Uri(_site.Address, Complete(path)).AbsoluteUri);
            await Expect(page.Locator("h1")).ToBeVisibleAsync();
            await Expect(page.GetByRole(AriaRole.Status)).ToHaveCountAsync(0);
            await Expect(page.GetByRole(AriaRole.Alert)).ToHaveCountAsync(0);
        }

        Assert.Empty(_site.Errors);
    }

    private static string Complete(string path) => path switch
    {
        "/device" => "/device?name=sw-lab-01",
        "/authorization" => "/authorization?device=sw-lab-01&profile=web",
        "/profile" => "/profile?name=web",
        _ => path,
    };

    [Fact]
    public async Task Old_browser_is_told_apart_from_a_failure()
    {
        // A browser that is too old, or whose settings forbid WebAssembly, cannot compile the program.
        await using var context = await chrome.Browser.NewContextAsync(new() { IgnoreHTTPSErrors = true });
        await context.AddInitScriptAsync("WebAssembly.Module = function () { throw new Error('not supported'); };");
        var page = await context.NewPageAsync();
        await page.GotoAsync(_site.Address.AbsoluteUri);
        await Expect(page.GetByText("This browser is too old")).ToBeVisibleAsync();
        await Expect(page.GetByText("Ce navigateur est trop ancien")).ToBeVisibleAsync();
        await Expect(page.Locator("#app")).ToBeHiddenAsync();
        await Expect(page.Locator("#blazor-error-ui")).ToBeHiddenAsync();
    }

    [Fact]
    public void Every_page_can_be_reloaded()
    {
        var pages = Directory.GetFiles(TextTests.Source, "*.razor", SearchOption.AllDirectories)
            .SelectMany(File.ReadLines).Where(l => l.StartsWith("@page ", StringComparison.Ordinal))
            .Select(l => l["@page ".Length..].Trim('"'));
        Assert.Equal(pages.Order(), WebInterface.Pages.Order());
    }

    [Fact]
    public async Task Choices_of_the_user_are_kept()
    {
        var page = await _site.OpenAsync(chrome, colors: ColorScheme.Dark);
        await Expect(page.Locator("body")).ToHaveCSSAsync("background-color", "rgb(20, 24, 30)");
        await page.Locator("#theme").SelectOptionAsync("light");
        await Expect(page.Locator("body")).ToHaveCSSAsync("background-color", "rgb(245, 246, 248)");
        await page.Locator("#language").SelectOptionAsync("fr");
        await Expect(page.Locator("h1")).ToHaveTextAsync("Tableau de bord");
        await page.ReloadAsync();
        await Expect(page.Locator("h1")).ToHaveTextAsync("Tableau de bord");
        await Expect(page.Locator("#theme")).ToHaveValueAsync("light");
        await Expect(page.Locator("body")).ToHaveCSSAsync("background-color", "rgb(245, 246, 248)");
    }

    [Fact]
    public async Task Devices_are_searched_and_filtered()
    {
        _site.World.Set(d => d with { State = DeviceState.Banned, StateReason = "x" });
        var page = await _site.OpenAsync(chrome, "/devices");
        var rows = page.Locator("tbody tr");
        await Expect(rows).ToHaveCountAsync(2);
        await page.GetByRole(AriaRole.Searchbox).FillAsync("lab-02");
        await page.Keyboard.PressAsync("Enter");
        await Expect(rows).ToHaveCountAsync(1);
        await page.GetByRole(AriaRole.Combobox, new() { Name = "State" }).SelectOptionAsync("banned");
        await Expect(page.GetByText("No device matches")).ToBeVisibleAsync();
        await page.GoBackAsync();
        await Expect(rows).ToHaveCountAsync(1);
        await page.GetByRole(AriaRole.Link, new() { Name = "Banned" }).ClickAsync();
        await Expect(rows).ToContainTextAsync(["sw-lab-01"]);
        await page.GetByRole(AriaRole.Link, new() { Name = "sw-lab-01" }).ClickAsync();
        await Expect(page.Locator("h1")).ToContainTextAsync("sw-lab-01");
    }

    [Fact]
    public async Task Person_without_identity_gets_an_explanation()
    {
        var page = await _site.OpenAsync(chrome, identity: null, language: "fr-FR");
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("AegisEST ne sait pas qui vous êtes");
    }

    [Fact]
    public async Task Files_need_no_identity_but_run_nothing_from_elsewhere()
    {
        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
        };
        using var client = new HttpClient(handler) { BaseAddress = _site.Address };
        var cancellation = TestContext.Current.CancellationToken;
        foreach (var path in new[] { "/", "/audit", "/app.css", "/_framework/blazor.webassembly.js" })
        {
            var response = await client.GetAsync(path, cancellation);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var policy = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
            Assert.StartsWith("default-src 'none'; script-src 'self' 'wasm-unsafe-eval';", policy, StringComparison.Ordinal);
            Assert.Contains("frame-ancestors 'none'", policy, StringComparison.Ordinal);
        }

        // The browser keeps the runtime, whose name changes with its content, but asks each time for the page.
        Assert.Equal("no-cache", (await client.GetAsync("/", cancellation)).Headers.CacheControl!.ToString());
        var runtime = Path.GetFileName(Directory.GetFiles(
            Path.Combine(AppContext.BaseDirectory, "web", "wwwroot", "_framework"), "dotnet.native.*.wasm").Single());
        var kept = await client.GetAsync($"/_framework/{runtime}", cancellation);
        Assert.Equal(TimeSpan.FromDays(365), kept.Headers.CacheControl!.MaxAge);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/devices", cancellation)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/other", cancellation)).StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, (await client.GetAsync("/AegisEST.Web.staticwebassets.endpoints.json", cancellation)).StatusCode);
    }
}

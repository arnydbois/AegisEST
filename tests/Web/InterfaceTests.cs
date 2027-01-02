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

    /// <summary>The menu stays in the window, at the same place, even when the content is long.</summary>
    [Fact]
    public async Task Menu_stays_visible_on_a_long_page()
    {
        var page = await _site.OpenAsync(chrome, "/devices");
        await page.SetViewportSizeAsync(1280, 600);
        var administration = page.Locator(".rail").GetByRole(AriaRole.Link, new() { Name = "Administration" });
        await Expect(administration).ToBeInViewportAsync(new() { Ratio = 1 });
        var before = await administration.BoundingBoxAsync();
        await page.EvaluateAsync("document.querySelector('main').style.height = '4000px'");
        var after = await administration.BoundingBoxAsync();
        Assert.Equal(before!.Y, after!.Y);

        await page.EvaluateAsync("window.scrollTo(0, 3000)");
        await Expect(administration).ToBeInViewportAsync(new() { Ratio = 1 });
        await Expect(page.Locator(".sub .nl").First).ToBeInViewportAsync(new() { Ratio = 1 });
    }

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
    public async Task Person_signs_in_and_out_in_the_page()
    {
        var page = await _site.OpenAsync(chrome, "/devices", identity: null, language: "fr-FR");
        await Expect(page.Locator("h1")).ToHaveTextAsync("AegisEST");
        await Expect(page.GetByText("Passerelle de certificats")).ToBeVisibleAsync();
        await Expect(page.GetByText(_site.Address.Host)).ToBeVisibleAsync();
        await page.GetByLabel("Compte Windows").FillAsync(@"LAB\alice");
        await page.GetByLabel("Mot de passe").FillAsync("faux");
        await page.Keyboard.PressAsync("Enter");
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("Le nom ou le mot de passe est faux");

        // The name stays, the password does not.
        await Expect(page.GetByLabel("Compte Windows")).ToHaveValueAsync(@"LAB\alice");
        await Expect(page.GetByLabel("Mot de passe")).ToHaveValueAsync("");

        // The page says what happens while the domain checks the password.
        _site.Domain!.Ready.Reset();
        await page.GetByLabel("Mot de passe").FillAsync(LabDomain.Password);
        await page.GetByRole(AriaRole.Button, new() { Name = "Se connecter" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Connexion en cours" })).ToBeDisabledAsync();
        _site.Domain.Ready.Set();

        // The page of the address opens, and a reload does not ask for the password again.
        await Expect(page.Locator("h1")).ToContainTextAsync("Inventaire");
        await page.ReloadAsync();
        await Expect(page.Locator("h1")).ToContainTextAsync("Inventaire");
        await Expect(page.Locator(".user")).ToContainTextAsync(@"LAB\alice");

        await page.GetByRole(AriaRole.Button, new() { Name = "Se déconnecter" }).ClickAsync();
        await Expect(page.GetByLabel("Mot de passe")).ToBeVisibleAsync();
        await Expect(page.GetByText("Votre session est terminée")).ToBeHiddenAsync();
        await page.ReloadAsync();
        await Expect(page.GetByLabel("Mot de passe")).ToBeVisibleAsync();
    }

    [Fact]
    public async Task End_of_the_session_brings_the_sign_in_page_back()
    {
        var page = await _site.OpenAsync(chrome, "/devices", identity: null);
        await SignInAsync(page);
        await Expect(page.Locator("h1")).ToContainTextAsync("inventory", new() { IgnoreCase = true });
        await page.Context.ClearCookiesAsync();
        await page.GetByRole(AriaRole.Link, new() { Name = "Banned" }).ClickAsync();
        await Expect(page.GetByText("Your session has ended")).ToBeVisibleAsync();
        await SignInAsync(page);
        await Expect(page).ToHaveURLAsync(new Uri(_site.Address, "/devices?state=banned").AbsoluteUri);
        await Expect(page.Locator(".user")).ToBeVisibleAsync();
    }

    [Fact]
    public async Task Person_with_a_certificate_has_nothing_to_type_or_to_close()
    {
        var page = await _site.OpenAsync(chrome);
        await Expect(page.Locator(".user")).ToContainTextAsync("certificate:operator");
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Sign out" })).ToHaveCountAsync(0);
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Browser_that_keeps_the_windows_session_tells_what_to_do()
    {
        // The real answer needs a domain. This one is what the browser gives when it does not trust the site.
        var page = await _site.OpenAsync(chrome, identity: null, language: "fr-FR");
        await page.RouteAsync("**/session/windows", route => route.FulfillAsync(
            new() { Status = 401, ContentType = "application/problem+json", Body = """{"code":"authentication-required","title":"x"}""" }));
        await page.GetByRole(AriaRole.Button, new() { Name = "Utiliser ma session Windows" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("zone Intranet local");
    }

    [Fact]
    public async Task Server_without_windows_accounts_asks_for_no_password()
    {
        await using var site = await Site.StartAsync(windowsAccounts: false);
        var page = await site.OpenAsync(chrome, identity: null, language: "fr-FR");
        await Expect(page.GetByText("Ce serveur n’accepte que les certificats")).ToBeVisibleAsync();
        await Expect(page.Locator("input")).ToHaveCountAsync(0);
        Assert.Empty(site.Errors);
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

    /// <summary>Signs in as the operator of the simulated domain.</summary>
    private static async Task SignInAsync(IPage page)
    {
        await page.GetByLabel("Windows account").FillAsync(@"LAB\alice");
        await page.GetByLabel("Password").FillAsync(LabDomain.Password);
        await page.GetByRole(AriaRole.Button, new() { Name = "Sign in", Exact = true }).ClickAsync();
    }
}

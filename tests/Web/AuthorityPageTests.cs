//===============================================================================================================
// Name        : AuthorityPageTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the page of the authority.
// Description : Problems shown to the operators, and emergency stop according to the role.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.AuthorityPageTests
//===============================================================================================================

using AegisEST.Inventory;
using AegisEST.Tests.Unit;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>State of the authority and its CRLs.</summary>
public sealed class AuthorityPageTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Fact]
    public async Task Nothing_is_reported_when_all_is_well()
    {
        var page = await _site.OpenAsync(chrome);
        await Expect(page.GetByText("Nothing to do.")).ToBeVisibleAsync();
        await page.GotoAsync(new Uri(_site.Address, "/authority").AbsoluteUri);
        await Expect(page.GetByText("CN=Lab issuing authority")).ToBeVisibleAsync();
        await Expect(page.GetByText("Valid", new() { Exact = true })).ToBeVisibleAsync();
        await Expect(page.GetByText("Every revocation is finished.")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToHaveCountAsync(0);
    }

    [Fact]
    public async Task Problems_of_the_authority_are_reported_on_the_dashboard()
    {
        using var key = World.NewKey();
        var certificate = await _site.World.Enroll(key);
        _site.World.SetState(certificate, CertificateState.Revoking);
        _site.Monitor.FailCrl(Site.CrlAddress, "It has expired.");
        _site.Monitor.FailRecords("The authority is stopped.");

        var page = await _site.OpenAsync(chrome, language: "fr-FR");
        var issue = page.GetByRole(AriaRole.Listitem).Filter(new() { HasText = "autorité ou sa CRL" });
        await issue.GetByRole(AriaRole.Link).ClickAsync();
        await Expect(page.GetByText("Non actualisée")).ToBeVisibleAsync();
        await Expect(page.GetByText("It has expired.")).ToBeVisibleAsync();
        await Expect(page.GetByText("The authority is stopped.")).ToBeVisibleAsync();
        await page.GetByRole(AriaRole.Link, new() { Name = "sw-lab-01" }).ClickAsync();
        await Expect(page.Locator("h1")).ToContainTextAsync("sw-lab-01");
    }

    [Fact]
    public async Task Refused_renewals_are_explained()
    {
        var now = _site.World.Clock.Now;
        _site.Monitor.AcceptCrl(Site.CrlAddress, now, "CN=Lab", now.AddDays(-8), now.AddDays(-1));
        var page = await _site.OpenAsync(chrome, "/authority");
        await Expect(page.GetByRole(AriaRole.Alert)).ToContainTextAsync("AegisEST refuses the renewals");
    }

    [Fact]
    public async Task Issuance_is_stopped_by_an_operator_and_resumed_by_an_administrator()
    {
        var page = await _site.OpenAsync(chrome, "/authority");
        await page.GetByRole(AriaRole.Button, new() { Name = "Stop the issuance" }).ClickAsync();
        var confirm = page.Locator("dialog").GetByRole(AriaRole.Button, new() { Name = "Stop the issuance" });
        await Expect(confirm).ToBeDisabledAsync();
        await page.GetByLabel("Reason (required)").FillAsync("suspected intrusion");
        await confirm.ClickAsync();
        await Expect(page.GetByText("Issuance stopped: suspected intrusion")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Button)).ToHaveCountAsync(0);
        Assert.Equal("certificate:operator", _site.World.Store.Current.IssuanceStop!.Author);

        page = await _site.OpenAsync(chrome, identity: "administrator", language: "fr-FR");
        await page.GetByRole(AriaRole.Listitem).Filter(new() { HasText = "émission des certificats est arrêtée" })
            .GetByRole(AriaRole.Link).ClickAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Reprendre les émissions" }).ClickAsync();
        await page.Locator("dialog").GetByRole(AriaRole.Button, new() { Name = "Reprendre les émissions" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Arrêter les émissions" })).ToBeVisibleAsync();
        Assert.Null(_site.World.Store.Current.IssuanceStop);
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Reader_only_sees_the_state_of_the_issuance()
    {
        var page = await _site.OpenAsync(chrome, "/authority", identity: "reader");
        await Expect(page.GetByText("Certificates are issued normally.")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Button)).ToHaveCountAsync(0);
    }
}

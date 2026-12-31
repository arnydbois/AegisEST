//===============================================================================================================
// Name        : AuthorityPageTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the page of the authority.
// Description : Problems shown to the operators, and emergency stop according to the role.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.AuthorityPageTests
//===============================================================================================================

using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.Enrollment;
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
        await Expect(page.GetByText("Elle a expiré.")).ToBeVisibleAsync();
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
    public async Task Missing_delta_crl_is_reported_without_saying_that_renewals_are_refused()
    {
        await using var site = await Site.StartAsync(
            new([Site.CrlAddress], canRevoke: true, canReadRecords: true, [Site.DeltaCrlAddress]));
        site.Monitor.FailCrl(Site.DeltaCrlAddress, "404 (Not Found)");
        var page = await site.OpenAsync(chrome);
        await page.GetByRole(AriaRole.Listitem).Filter(new() { HasText = "authority or its CRL" })
            .GetByRole(AriaRole.Link).ClickAsync();
        await Expect(page.GetByText("404 (Not Found)")).ToBeVisibleAsync();
        Assert.Equal(
            [$"{Site.CrlAddress} Valid", $"{Site.DeltaCrlAddress} Delta CRL Unavailable"],
            await page.Locator(".card h3").AllTextContentsAsync());
        await Expect(page.GetByText("Renewals continue with the complete CRL")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Alert)).ToHaveCountAsync(0);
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
    public async Task Restored_database_is_explained_and_resumes_only_after_the_records_were_read()
    {
        await Restore(RestoreState.RecordsNotRead);
        var page = await _site.OpenAsync(chrome, "/authority", identity: "administrator");
        await Expect(page.GetByText("Issuance stopped: the database was restored from a backup")).ToBeVisibleAsync();
        await Expect(page.GetByText("AegisEST has not read the records of the authority again yet")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Button)).ToHaveCountAsync(0);

        await Restore(RestoreState.RecordsRead);
        page = await _site.OpenAsync(chrome, "/authority", identity: "administrator", language: "fr-FR");
        await Expect(page.GetByText("Vérifiez les certificats inconnus")).ToBeVisibleAsync();
        await page.GetByRole(AriaRole.Button, new() { Name = "Reprendre les émissions" }).ClickAsync();
        await page.Locator("dialog").GetByRole(AriaRole.Button, new() { Name = "Reprendre les émissions" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Button, new() { Name = "Arrêter les émissions" })).ToBeVisibleAsync();

        Task Restore(RestoreState state) => _site.World.Store.TransactAsync(
            s =>
            {
                s.SaveIssuanceStop(new("", null, _site.World.Clock.Now) { Restore = state });
                return 0;
            },
            TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Operator_links_an_unknown_certificate_to_a_device()
    {
        await AddUnknownAsync(UnknownCertificateKind.IssuedElsewhere);
        var page = await _site.OpenAsync(chrome, "/unknown");
        await page.GetByRole(AriaRole.Button, new() { Name = "Link sw-lab-01.example.com to a device" }).ClickAsync();
        var dialog = page.Locator("dialog");
        var name = dialog.GetByLabel("Name of the device");

        // The name in the certificate is only a suggestion: this one is not the name of a device.
        await Expect(name).ToHaveValueAsync("sw-lab-01.example.com");
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Link the certificate" }).ClickAsync();
        await Expect(dialog.GetByRole(AriaRole.Alert)).ToContainTextAsync("This device does not exist.");
        await name.FillAsync("sw-lab-01");
        await dialog.GetByRole(AriaRole.Button, new() { Name = "Link the certificate" }).ClickAsync();

        // The page of the device shows the result.
        await Expect(page.Locator("h1")).ToContainTextAsync("sw-lab-01");
        await Expect(page.Locator(".cert h3")).ToHaveTextAsync("Issued without AegisEST");
        await Expect(page.Locator(".cert .pill")).ToHaveTextAsync("Linked");
        await page.GetByRole(AriaRole.Link, new() { Name = "History" }).ClickAsync();
        await Expect(page.GetByRole(AriaRole.Rowheader, new() { Name = "Certificate linked to a device" })).ToBeVisibleAsync();
        Assert.Equal(CertificateState.Linked, Assert.Single(_site.World.Store.Current.Certificates.Values).State);
    }

    [Fact]
    public async Task Certificate_that_nobody_approved_is_linked_with_a_warning_and_only_by_an_operator()
    {
        await AddUnknownAsync(UnknownCertificateKind.NotApproved);
        var page = await _site.OpenAsync(chrome, "/unknown", language: "fr-FR");
        await page.GetByRole(AriaRole.Button, new() { Name = "Rattacher" }).ClickAsync();
        await Expect(page.Locator("dialog .alert")).ToContainTextAsync("La passerelle est peut-être piratée");

        page = await _site.OpenAsync(chrome, "/unknown", identity: "reader");
        await Expect(page.GetByRole(AriaRole.Cell, new() { Name = "Not approved by AegisEST" })).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Button)).ToHaveCountAsync(0);
    }

    [Fact]
    public async Task Reader_only_sees_the_state_of_the_issuance()
    {
        var page = await _site.OpenAsync(chrome, "/authority", identity: "reader");
        await Expect(page.GetByText("Certificates are issued normally.")).ToBeVisibleAsync();
        await Expect(page.GetByRole(AriaRole.Button)).ToHaveCountAsync(0);
    }

    /// <summary>Has the authority issue a certificate that AegisEST does not know.</summary>
    private async Task AddUnknownAsync(UnknownCertificateKind kind)
    {
        using var key = World.NewKey();
        var issued = _site.World.Authority.Issue(World.Request(key)).Certificate;
        using var parsed = X509CertificateLoader.LoadCertificate(issued);
        _site.Records.Outcome = id => new AuthorityOutcome.Issued(issued, id);
        await ((SqliteTestStore)_site.World.Store).Store.ChangeAsync(
            s =>
            {
                s.Save(new UnknownCertificate(parsed.SerialNumber, kind, "18", @"LAB\alice", parsed.NotAfter, _site.World.Clock.Now)
                {
                    CommonName = "sw-lab-01.example.com",
                });
                return 0;
            },
            TestContext.Current.CancellationToken);
    }
}

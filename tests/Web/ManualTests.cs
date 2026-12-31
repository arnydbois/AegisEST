//===============================================================================================================
// Name        : ManualTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the manual of the interface.
// Description : Same contents in both languages, links, search, and pictures that still show the interface. Can also
//               take the pictures again, see src/AegisEST.Web/README.md.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.ManualTests
//===============================================================================================================

using System.Text.RegularExpressions;
using AegisEST.API;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Tests.Unit;
using AegisEST.Web;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace AegisEST.Tests.Web;

/// <summary>The manual, and the button that opens it.</summary>
public sealed partial class ManualTests(Chrome chrome) : IAsyncLifetime
{
    private Site _site = null!;

    public static TheoryData<string> Languages => ["en", "fr"];

    public async ValueTask InitializeAsync() => _site = await Site.StartAsync();

    public ValueTask DisposeAsync() => _site.DisposeAsync();

    [Fact]
    public void Both_languages_explain_the_same_things()
    {
        Assert.Equal(Structure().Matches(Read("en")).Select(m => m.Value), Structure().Matches(Read("fr")).Select(m => m.Value));
    }

    [Theory, MemberData(nameof(Languages))]
    public void Links_lead_somewhere(string language)
    {
        var manual = Read(language);
        var topics = Topic().Matches(manual).Select(m => m.Groups[1].Value).ToList();
        Assert.All(Link().Matches(manual).Select(m => m.Groups[1].Value), t => Assert.Contains(t, topics));
        Assert.All(Manual.Topics.Values, t => Assert.Contains(t, topics));
        Assert.Equal(WebInterface.Pages.Except(["/not-found"]).Order(), Manual.Topics.Keys.Order());
    }

    /// <summary>These refusals are in the history of a device with their name.</summary>
    [Theory, MemberData(nameof(Languages))]
    public void Refusals_are_explained(string language)
    {
        var manual = Read(language);
        Assert.All(
            Enum.GetValues<RefusalReason>().Except(
            [
                // Clear by their name, never recorded, or replaced by the answer of the authority.
                RefusalReason.UnsupportedOperation, RefusalReason.MalformedRequest, RefusalReason.InvalidSignature,
                RefusalReason.CredentialsMissing, RefusalReason.AuthorityDenied, RefusalReason.AuthorityUnavailable,
                RefusalReason.CertificateWithheld,
            ]),
            r => Assert.Contains($"<code>{r}</code>", manual, StringComparison.Ordinal));
    }

    /// <summary>The button follows the page, and always uses the same tab.</summary>
    [Fact]
    public async Task Button_opens_the_manual_at_the_page_shown()
    {
        var page = await _site.OpenAsync(chrome, "/late", language: "fr-FR");
        var manual = await page.RunAndWaitForPopupAsync(() => page.Locator(".help").ClickAsync());
        await Expect(Title(manual)).ToHaveTextAsync("Renouvellements en retard");
        await Expect(manual.Locator("nav [aria-current]")).ToHaveTextAsync("Renouvellements en retard");

        // The same tab shows the next page.
        await page.GetByRole(AriaRole.Link, new() { Name = "Administration" }).ClickAsync();
        await Expect(page.Locator("h1")).ToHaveTextAsync("Journal d’audit");
        await page.Locator(".help").ClickAsync();
        await Expect(Title(manual)).ToHaveTextAsync("Journal d’audit");
        Assert.Equal(2, page.Context.Pages.Count);

        await manual.Locator("#other").ClickAsync();
        await Expect(Title(manual)).ToHaveTextAsync("Audit log");
        Assert.Empty(_site.Errors);
    }

    [Fact]
    public async Task Person_who_cannot_sign_in_can_read_the_manual()
    {
        var page = await _site.OpenAsync(chrome, identity: null);
        var manual = await page.RunAndWaitForPopupAsync(
            () => page.GetByRole(AriaRole.Link, new() { Name = "Help with signing in" }).ClickAsync());
        await Expect(Title(manual)).ToHaveTextAsync("Open the interface and sign in");
    }

    [Fact]
    public async Task Topics_do_not_all_appear_while_the_page_loads()
    {
        // Opened first in the application, whose page is then left for the manual with a slow script.
        var page = await _site.OpenAsync(chrome, identity: null);
        var release = new TaskCompletionSource();
        await page.RouteAsync("**/manual.js", async route =>
        {
            await release.Task;
            await route.ContinueAsync();
        });
        var address = new Uri(new Uri(page.Url), "/manual/en.html").AbsoluteUri;
        await page.GotoAsync(address, new() { WaitUntil = WaitUntilState.Commit });
        await Expect(page.Locator("article")).ToHaveCountAsync(18);
        await Expect(page.Locator("article:visible")).ToHaveCountAsync(0);

        release.SetResult();
        await Expect(page.Locator("article:visible")).ToHaveCountAsync(1);
    }

    [Theory]
    [InlineData("fr", "équipement volé", "Bannir un équipement")]
    [InlineData("fr", "revoquer", "Révocation")]
    [InlineData("en", "lost code", "Open an enrollment")]
    [InlineData("en", "intrusion", "Emergency stop")]
    public async Task Search_finds_what_to_do(string language, string words, string expected)
    {
        var page = await _site.OpenAsync(chrome, $"/manual/{language}.html", identity: null);
        await page.Locator("#search").FillAsync(words);
        var results = page.Locator("#results");
        await Expect(results).ToContainTextAsync(expected);
        await results.Locator("a").First.ClickAsync();
        await Expect(results).ToBeHiddenAsync();
        await Expect(page.Locator("article:visible")).ToHaveCountAsync(1);

        await page.Locator("#search").FillAsync("zzzz");
        await Expect(results.Locator("a")).ToHaveCountAsync(0);
        await page.Locator("#search").FillAsync("");
        await Expect(page.Locator("article:visible")).ToHaveCountAsync(1);
    }

    /// <summary>
    /// What the pictures show is still in the interface, in the order of the explanations. To take the pictures again, set
    /// <c>AEGISEST_WRITE_MANUAL</c> to the folder <c>src/AegisEST.Web/wwwroot/manual</c>.
    /// </summary>
    [Theory, MemberData(nameof(Languages))]
    public async Task Pictures_show_the_interface(string language)
    {
        await FillAsync();
        var manual = Read(language);
        var folder = Environment.GetEnvironmentVariable("AEGISEST_WRITE_MANUAL");
        var pages = new Dictionary<string, IPage>();
        Assert.Equal(
            Figure().Matches(manual).Select(m => m.Groups[1].Value).Order(), Pictures.Select(p => p.Name).Order());
        foreach (var picture in Pictures)
        {
            if (!pages.TryGetValue(picture.Identity, out var page))
            {
                pages[picture.Identity] = page = await _site.OpenAsync(
                    chrome, identity: picture.Identity, language: language == "fr" ? "fr-FR" : "en-US");
            }

            await page.SetViewportSizeAsync(1160, picture.Height);
            await page.GotoAsync(new Uri(_site.Address, picture.Path).AbsoluteUri);
            await Expect(page.GetByRole(AriaRole.Status)).ToHaveCountAsync(0);
            await Expect(page.Locator("h1")).ToBeVisibleAsync();
            await picture.Prepare(page);
            var explained = Figure().Matches(manual).Single(m => m.Groups[1].Value == picture.Name).Value;
            Assert.Equal(Regex.Count(explained, "<li>"), picture.Marks.Length);
            foreach (var mark in picture.Marks)
            {
                await Expect(page.Locator(mark).First).ToBeInViewportAsync();
            }

            if (folder is not null)
            {
                await page.EvaluateAsync(AddMarks, picture.Marks);
                await page.ScreenshotAsync(new() { Path = Path.Combine(folder, language, picture.Name + ".png") });
            }
        }

        Assert.Empty(_site.Errors);
    }

    [Theory, MemberData(nameof(Languages))]
    public async Task Pictures_are_delivered(string language)
    {
        var page = await _site.OpenAsync(chrome, $"/manual/{language}.html", identity: null);
        foreach (var picture in Pictures)
        {
            var answer = await page.APIRequest.GetAsync(new Uri(_site.Address, $"/manual/{language}/{picture.Name}.png").AbsoluteUri);
            Assert.True(answer.Ok, picture.Name);
        }
    }

    /// <summary>Puts a number on each element. In a dialog, only what the dialog contains is above it.</summary>
    private const string AddMarks = """
        marks => {
          document.activeElement?.blur();
          const parent = document.querySelector('dialog[open]') ?? document.body;
          marks.forEach((mark, i) => {
            const marked = document.querySelector(mark);
            const at = marked.getBoundingClientRect();
            // On the corner where there is room, or else next to the text.
            const [left, top] = marked.matches('.b, .filters *, .top select, .tiles, .issues, .dom, .nl, th') ? [at.left - 13, at.top - 11]
              : marked.matches('.pill') ? [at.right + 5, at.top - 1] : [at.left - 27, at.top];
            const badge = document.createElement('b');
            badge.textContent = i + 1;
            Object.assign(badge.style, {
              position: 'fixed', zIndex: 9, width: '22px', height: '22px', borderRadius: '50%', background: '#c2410c',
              color: '#fff', font: '700 12px/22px sans-serif', textAlign: 'center', boxShadow: '0 0 0 2px #fff',
              left: `${Math.max(3, left)}px`, top: `${Math.max(3, top)}px`,
            });
            parent.append(badge);
          });
        }
        """;

    private static readonly Picture[] Pictures =
    [
        new("screen", "/devices", 460, [".user > span", ".help", "#language", "#theme", ".rail .dom", ".sub .nl"]),
        new("dashboard", "/", 800, [".tiles", ".issues", "main section:nth-of-type(2) h2"]),
        new("inventory", "/devices", 450,
            [".filters input", ".filters select", ".ph .b", ".ph .b:nth-of-type(2)", "tbody a", "thead th:nth-child(4)"]),
        new("new-device", "/new-device", 860,
            ["#name", "#profile", "#subjects", "#dns", "#ip", ".choice input", "form .b.p"])
        {
            Prepare = async page =>
            {
                await page.Locator("#name").FillAsync("sw-lab-03");
                await page.Locator("#profile").SelectOptionAsync("web");
                await page.Locator("#subjects").FillAsync("CN=sw-lab-03.example.com, O=Example");
                await page.Locator("#dns").FillAsync("sw-lab-03.example.com");
                await page.Locator("#ip").FillAsync("192.0.2.13");
            },
        },
        new("device", "/device?name=sw-lab-01", 560,
        [
            "h1 .pill", ".ph .b.p", ".ph .b:nth-of-type(2)", ".ph .b.d", ".tabs a", ".cert .what", ".cert .life",
        ]),
        new("identity", "/device?name=sw-lab-01&tab=identity", 460, [".tools .b", "h3 .acts"]),
        new("enroll", "/device?name=sw-lab-01", 560,
            ["dialog dl > div:nth-child(1)", "dialog dl > div:nth-child(2)", "dialog dl > div:nth-child(3)", "dialog .b.p"])
        {
            Prepare = async page =>
            {
                await page.Locator(".ph .b.p").ClickAsync();
                await page.Locator("dialog .b.p").ClickAsync();
                await page.Locator("#code").WaitForAsync();
            },
        },
        new("ban", "/device?name=sw-lab-01", 560, ["dialog p", "#reason", "dialog .b.r"])
        {
            Prepare = async page =>
            {
                await page.Locator(".ph .b.d").ClickAsync();
                await page.Locator("#reason").FillAsync("INC-0042");
            },
        },
        new("unknown", "/unknown", 450, ["thead th:nth-child(2)", "thead th:nth-child(3)", "thead th:nth-child(4)", "tbody button"]),
        new("authority", "/authority", 760,
        [
            "main > section h2", "main .b.d", "main h3 .pill", "main .card dl > div:nth-child(4)",
            "main > section:nth-of-type(3) h2", "main > section:nth-of-type(4) h2",
        ]),
        new("audit", "/audit", 560,
        [
            "thead th:nth-child(1)", "thead th:nth-child(2)", "thead th:nth-child(3)", "thead th:nth-child(4)",
            "thead th:nth-child(5)",
        ]),
        new("profile", "/profile?name=web", 860, ["#template", "#authorities", "#labels", ".choice input", "fieldset legend"])
        {
            Identity = "both",
        },
    ];

    /// <summary>Two devices, a late renewal, two unknown certificates and a refusal.</summary>
    private async Task FillAsync()
    {
        var world = _site.World;
        var now = world.Clock.Now;
        using var key = World.NewKey();
        using var otherKey = World.NewKey();
        world.Clock.Now = now.AddDays(-6.2);
        world.Authority.Validity = TimeSpan.FromDays(7);
        await world.Enroll(otherKey, world.OtherDevice);
        world.Clock.Now = now.AddHours(-3);
        world.Authority.Validity = TimeSpan.FromDays(365);
        await world.Enroll(key);
        await world.BeginEnroll("wrong", World.Request(key));
        world.Clock.Now = now;
        ((SqliteTestStore)world.Store).Run(session =>
        {
            session.Save(new UnknownCertificate(
                "4A00000012D5C1", UnknownCertificateKind.IssuedElsewhere, "18", @"LAB\alice", now.AddDays(365), now)
            {
                CommonName = "test.example.com",
            });
            return true;
        });
    }

    private static string Read(string language) => File.ReadAllText(
        Path.Combine(AppContext.BaseDirectory, "web", "wwwroot", "manual", language + ".html"));

    [GeneratedRegex(@"<(article|h1|h2|p|ul|ol|li|tr|figure|pre|code)\b( id=""[^""]*"")?|href=""#[^""]*""")]
    private static partial Regex Structure();

    [GeneratedRegex(@" id=""([^""]+)""")]
    private static partial Regex Topic();

    [GeneratedRegex(@"href=""#([^""]+)""")]
    private static partial Regex Link();

    [GeneratedRegex(@"<figure id=""shot-([^""]+)"">.*?</figure>", RegexOptions.Singleline)]
    private static partial Regex Figure();

    /// <summary>A picture of the manual.</summary>
    /// <param name="Name">Name of the file.</param>
    /// <param name="Path">Page.</param>
    /// <param name="Height">Height of the window.</param>
    /// <param name="Marks">Selector of each element that has a number.</param>
    private sealed record Picture(string Name, string Path, int Height, string[] Marks)
    {
        public string Identity { get; init; } = "operator";

        public Func<IPage, Task> Prepare { get; init; } = _ => Task.CompletedTask;
    }

    /// <summary>
    /// Finds the title of the topic shown. Until the manual is ready, all of them can seem visible, because its style is
    /// not read yet.
    /// </summary>
    private static ILocator Title(IPage manual) => manual.Locator("html[data-ready] h1:visible");
}

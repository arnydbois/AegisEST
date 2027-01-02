//===============================================================================================================
// Name        : Pictures.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Draws the pages of the assistant.
// Description : With sample values and in both languages, for the tests and the documentation. Also checks that the window
//               gives back the values that it received. Reads and changes nothing on the server.
//===============================================================================================================

using System.Drawing.Imaging;
using System.Globalization;
using System.Text.Json;
using AegisEST.Installation;

namespace AegisEST.Setup;

/// <summary>Pictures of the window.</summary>
internal static class Pictures
{
    private static readonly ServerCertificate[] Certificates =
    [
        new("0123456789ABCDEF0123456789ABCDEF01234567", "est.example.com", "Example CA", new(2027, 12, 31, 0, 0, 0, TimeSpan.Zero), ["est.example.com"]),
        new("89ABCDEF0123456789ABCDEF0123456789ABCDEF", "pki-admin.example.com", "Example CA", new(2027, 12, 31, 0, 0, 0, TimeSpan.Zero), ["pki-admin.example.com"]),
    ];

    private static readonly ServerSettings Settings = new()
    {
        ControlAccount = @"EXAMPLE\est-control$",
        GatewayAccount = @"EXAMPLE\est-gateway$",
        Authority = @"ca.example.com\Example CA",
        GatewayCertificate = Certificates[0].Thumbprint,
        GatewayNetworks = "192.0.2.0/24, 198.51.100.7",
        WebCertificate = Certificates[1].Thumbprint,
        WebNetworks = "203.0.113.0/24",
        DesktopShortcut = "https://pki-admin.example.com:8444/",
        WindowsSignIn = "pki-admin.example.com",
        Administrators = [@"EXAMPLE\pki-admins"],
        Operators = [@"EXAMPLE\network-team", @"EXAMPLE\pki-operators"],
    };

    private static readonly (string Programs, string Configuration) Places = (@"D:\AegisEST", @"D:\AegisEST-data");

    private static readonly PublisherSettings Publisher = new()
    {
        PublisherAccount = @"EXAMPLE\est-publish$",
        Authority = @"ca.example.com\Example CA",
    };

    private static readonly DomainSettings Domain = new()
    {
        WebName = "pki-admin.example.com",
        WebAddress = "192.0.2.10",
        EstServer = "EST1",
        AuthorityServer = "CA1",
        OperatorGroup = new("network-team", true),
    };

    /// <summary>Draws every page.</summary>
    /// <returns>0, or 1 if a value was lost or a text was cut.</returns>
    public static int Draw(string folder)
    {
        foreach (var language in new[] { "en", "fr" })
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(language);
            Directory.CreateDirectory(Path.Combine(folder, language));
            using var window = new ServerWindow(Settings, default, exists: false, Certificates, Places);
            window.Show();
            if (JsonSerializer.Serialize(window.Collect()) != JsonSerializer.Serialize(Settings))
            {
                return 1;
            }

            window.ShowFindings(
            [
                new(FindingLevel.Good, "UsableAccount", Settings.ControlAccount),
                new(FindingLevel.Good, "UsableAccount", Settings.GatewayAccount),
                new(FindingLevel.Good, "KnownMember", Settings.Administrators[0]),
                new(FindingLevel.Good, "GoodCertificate", Certificates[1].Subject, Certificates[1].End),
                new(FindingLevel.Good, "FreePort", 443),
                new(FindingLevel.Good, "GoodName", Certificates[1].Subject),
                new(FindingLevel.Warning, "NoPrincipal", "HTTP/" + Certificates[1].Subject),
                new(FindingLevel.Good, "GoodTemplates", "EstDevices"),
            ]);
            for (var i = 0; i < window.Pages.Count; i++)
            {
                if (i == window.Pages.Count - 1)
                {
                    window.ShowDone();
                }

                window.Go(i);
                Save(window, Path.Combine(folder, language, $"{i + 1}.png"));

                // Unlike a label, a checkbox does not go to the next line: its text would be cut.
                var page = window.Pages[i];
                if (page.Controls.OfType<CheckBox>().Any(c => c.PreferredSize.Width > page.ClientSize.Width - page.Padding.Horizontal))
                {
                    return 1;
                }
            }

            using var request = new CertificateWindow("pki-admin.example.com", [new("WebServerP384", "Web server P-384", "ECDSA", 384)]);
            request.Show();
            Save(request, Path.Combine(folder, language, "certificate.png"));

            // The same page with its mistakes, which take more room.
            window.Go(0);
            window.Pages[0].Show(new ServerSettings().Check());
            Save(window, Path.Combine(folder, language, "problems.png"));

            using var publisher = new PublisherWindow(Publisher, [Publisher.Authority], Places);
            publisher.Show();
            if (publisher.Collect() != Publisher)
            {
                return 1;
            }

            Save(publisher, Path.Combine(folder, language, "publisher-1.png"));
            publisher.ShowFindings(
            [
                new(FindingLevel.Good, "UsableAccount", Publisher.PublisherAccount),
                new(FindingLevel.Good, "GoodManageCa", Publisher.PublisherAccount),
            ]);
            publisher.Go(1);
            Save(publisher, Path.Combine(folder, language, "publisher-2.png"));
            publisher.ShowDone();
            publisher.Go(2);
            Save(publisher, Path.Combine(folder, language, "publisher-3.png"));

            using var domain = new DomainWindow(Domain);
            domain.Show();
            if (domain.Collect() != Domain)
            {
                return 1;
            }

            domain.ShowFindings(
            [
                new(FindingLevel.Good, "KnownKdsKey"),
                new(FindingLevel.Planned, "NewAccount", @"EXAMPLE\est-gateway$", Domain.EstServer),
                new(FindingLevel.Planned, "NewAccount", @"EXAMPLE\est-control$", Domain.EstServer),
                new(FindingLevel.Planned, "NewAccount", @"EXAMPLE\est-publish$", Domain.AuthorityServer),
                new(FindingLevel.Planned, "NewPrincipal", "HTTP/" + Domain.WebName, @"EXAMPLE\est-control$"),
                new(FindingLevel.Planned, "NewGroup", @"EXAMPLE\AegisEST-Readers"),
                new(FindingLevel.Good, "KeptGroup", @"EXAMPLE\network-team", 2, "Alice, Bob"),
                new(FindingLevel.Planned, "NewGroup", @"EXAMPLE\AegisEST-Administrators"),
                new(FindingLevel.Planned, "NewAddress", Domain.WebName, Domain.WebAddress),
            ]);
            for (var i = 0; i < domain.Pages.Count; i++)
            {
                if (i == domain.Pages.Count - 1)
                {
                    domain.ShowDone();
                }

                domain.Go(i);
                Save(domain, Path.Combine(folder, language, $"domain-{i + 1}.png"));
            }
        }

        return 0;
    }

    private static void Save(Form window, string file)
    {
        Application.DoEvents();
        using var picture = new Bitmap(window.Width, window.Height);
        window.DrawToBitmap(picture, new(Point.Empty, picture.Size));
        picture.Save(file, ImageFormat.Png);
    }
}

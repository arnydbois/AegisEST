//===============================================================================================================
// Name        : TextTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the translations.
// Description : Same texts in both languages, and a text for each word that the pages or the API use.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.TextTests
//===============================================================================================================

using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Web;
using Microsoft.AspNetCore.Http.HttpResults;

namespace AegisEST.Tests.Web;

/// <summary>Texts of the interface: both languages must have all of them.</summary>
public partial class TextTests
{
    public static readonly string Source = Path.Combine(AppContext.BaseDirectory, "source");

    private static readonly Dictionary<string, string> English = Read("Texts.resx");
    private static readonly Dictionary<string, string> French = Read("Texts.fr.resx");

    [Fact]
    public void Both_languages_have_the_same_texts()
    {
        Assert.Equal(English.Keys.Order(), French.Keys.Order());
        Assert.All(English, e => Assert.Equal(Arguments(e.Value), Arguments(French[e.Key])));
        Assert.All(French.Values.Concat(English.Values), t => Assert.False(string.IsNullOrWhiteSpace(t)));
    }

    [Fact]
    public void Texts_of_the_pages_exist()
    {
        var used = Directory.GetFiles(Source, "*.razor", SearchOption.AllDirectories)
            .SelectMany(f => Use().Matches(File.ReadAllText(f))).Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).Distinct().ToList();
        Assert.True(used.Count > 50);
        Assert.All(used, k => Assert.Contains(k, English.Keys));
    }

    [Fact]
    public void Mistakes_explained_by_the_server_are_translated()
    {
        // Each sentence of these files is shown to a person who made a mistake, or whose CRL is refused.
        string[] files =
        [
            "ProfileSettings.cs", "AuthorizationSettings.cs", "InventoryName.cs", "InventoryEditor.cs", "InventoryOperations.cs",
            "Operations.cs", "SessionOperations.cs", "Settings.cs", "SettingsOperations.cs", "CertificateFingerprint.cs",
            "RevocationLists.cs", "CertificateRevocationList.cs",
        ];
        var sentences = files.SelectMany(Sentences).ToList();
        Assert.True(sentences.Count > 45);
        Assert.All(sentences, s => Assert.NotEqual(s, InFrench(s)));
    }

    [Theory]
    [InlineData(
        "sw-lab-01: the name dc.other.example is not below a domain of the profile web, which accepts example.com, lab.example.",
        "sw-lab-01 : le nom dc.other.example n’est pas sous un domaine du profil web, qui accepte example.com, lab.example.")]
    [InlineData("http://pki.example.com:8080/ca.crl: It has expired.", "http://pki.example.com:8080/ca.crl : Elle a expiré.")]
    [InlineData("subjects CN=sw1; names sw1.example.com 192.0.2.1; renewal allowed", "sujets CN=sw1 ; noms sw1.example.com 192.0.2.1 ; renouvellement permis")]
    [InlineData("subjects CN=sw1; names ; renewal refused", "sujets CN=sw1 ; aucun autre nom ; renouvellement refusé")]
    [InlineData(
        "template LabWeb; usages 1.3.6.1.5.5.7.3.1; at most 732 days; key reuse AllowedUntilAge, 1461 days; channel binding required False; domains not limited; authorities AB CD",
        "modèle LabWeb ; usages 1.3.6.1.5.5.7.3.1 ; 732 jours au plus ; même clé acceptée pendant 1461 jours ; liaison au canal non exigée ; domaines sans limite ; autorités AB CD")]
    [InlineData("\"CN=a; b\" is not a valid subject. Write it as O=Example, CN=sw1.", "« CN=a; b » n’est pas un sujet valable. Écrivez-le comme O=Example, CN=sw1.")]
    [InlineData("Request 32: Refusé par le module de stratégie", "Demande 32 : Refusé par le module de stratégie")]
    [InlineData("Request 32: the certificate was revoked", "Demande 32 : le certificat a été révoqué")]
    [InlineData("Withheld: public key", "Retenu : clé publique")]
    [InlineData("CRL: http://a.example/1.crl; delta CRL: http://a.example/2.crl", "CRL : http://a.example/1.crl ; CRL delta : http://a.example/2.crl")]
    [InlineData("syslog: log.example.com, recognized by the authorities of the system", "syslog : log.example.com, reconnu par les autorités du système")]
    [InlineData("Refus 0x80094012 : droits insuffisants", "Refus 0x80094012 : droits insuffisants")]
    [InlineData("", "")]
    public void Text_of_the_server_is_translated(string text, string expected)
    {
        // The spaces before the punctuation of the French texts do not break.
        Assert.Equal(expected, InFrench(text).Replace('\u00a0', ' '));
        Assert.Equal(text, new ServerTexts(English).Translate(text, (k, v) => Write(English[k], v)));
    }

    [Fact]
    public void Words_of_the_api_are_translated()
    {
        Check<Role>("Role");
        Check<DeviceState>("State");
        Check<AuditAction>("Action");
        Check<AuditResult>("Result", AuditResult.Success);
        Check<UnknownCertificateKind>("Kind");
        Check<KeyReuse>("Reuse");
        Check<CrlState>("Crl");
        Check<RefusalReason>("Refusal");
        Assert.All((string[])["simpleEnroll", "simpleReenroll"], o => Assert.Contains($"Refusal_{o}", English.Keys));
        var problems = typeof(Problems).GetProperties(BindingFlags.Static | BindingFlags.Public)
            .Select(p => (ProblemHttpResult)p.GetValue(null)!)
            .Concat(from status in (int[])[401, 403, 404, 500] select Problems.FromStatus(status))
            .Select(p => (string)p.ProblemDetails.Extensions["code"]!)
            .Except(["header-missing"]);
        Assert.All(problems, c => Assert.Contains($"Problem_{c}", English.Keys));
    }

    /// <summary>Translates a text of the server into French.</summary>
    private static string InFrench(string text) => new ServerTexts(English).Translate(text, (k, v) => Write(French[k], v));

    private static string Write(string text, object[] values) => string.Format(CultureInfo.InvariantCulture, text, values);

    /// <summary>Finds the sentences in a file of the server, with an example for each value.</summary>
    private static IEnumerable<string> Sentences(string file)
    {
        var code = string.Join('\n', File.ReadLines(Path.Combine(AppContext.BaseDirectory, "server", file))
            .Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)));
        var operations = file.EndsWith("Operations.cs", StringComparison.Ordinal);
        code = Continuation().Replace(code, "");

        // The files of the operations also contain the documentation of the API, which is not translated.
        return Sentence().Matches(code).Where(m => !operations || Refused().IsMatch(code[..m.Index])).Select(m => m.Groups[1].Value)
            .Where(s => s.EndsWith('.') && s.Count(c => c == ' ') > 1)
            .Select(s => Value().Replace(s, "x").Replace("\\\"", "\"", StringComparison.Ordinal));
    }

    private static void Check<T>(string kind, params T[] except)
        where T : struct, Enum =>
        Assert.All(
            Enum.GetValues<T>().Except(except),
            v => Assert.Contains($"{kind}_{JsonNamingPolicy.CamelCase.ConvertName(v.ToString())}", English.Keys));

    private static Dictionary<string, string> Read(string file) => XDocument.Load(Path.Combine(Source, file)).Root!
        .Elements("data").ToDictionary(d => d.Attribute("name")!.Value, d => d.Element("value")!.Value);

    private static IEnumerable<string> Arguments(string text) => Argument().Matches(text).Select(m => m.Value).Order();

    [GeneratedRegex(@"\bT\[""([^""]+)""|new\(""(?:/[^""]*"", "")?([A-Z][^""]+)""")]
    private static partial Regex Use();

    // A text between quotes. The code of a value can contain others.
    [GeneratedRegex(@"\$?""((?:\{[^{}]*\}|\\.|[^""\\{])*)""")]
    private static partial Regex Sentence();

    [GeneratedRegex(@"\b(Invalid|InvalidDataException)\(\s*\z", RegexOptions.RightToLeft)]
    private static partial Regex Refused();

    // A long text is written on several lines.
    [GeneratedRegex(@"""\s*\+ \$?""")]
    private static partial Regex Continuation();

    [GeneratedRegex(@"\{[^{}]*\}")]
    private static partial Regex Value();

    [GeneratedRegex(@"\{\d\}")]
    private static partial Regex Argument();
}

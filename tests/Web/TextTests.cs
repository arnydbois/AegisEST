//===============================================================================================================
// Name        : TextTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the translations.
// Description : Same texts in both languages, and a text for each word that the pages or the API use.
// Usage       : dotnet run --project tests/Web -- -class AegisEST.Tests.Web.TextTests
//===============================================================================================================

using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AegisEST.API;
using AegisEST.Audit;
using AegisEST.Inventory;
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
    public void Words_of_the_api_are_translated()
    {
        Check<Role>("Role");
        Check<DeviceState>("State");
        Check<AuditAction>("Action");
        Check<AuditResult>("Result", AuditResult.Success);
        Check<UnknownCertificateKind>("Kind");
        Check<KeyReuse>("Reuse");
        Check<CrlState>("Crl");
        var problems = typeof(Problems).GetProperties(BindingFlags.Static | BindingFlags.Public)
            .Select(p => (ProblemHttpResult)p.GetValue(null)!)
            .Concat(from status in (int[])[401, 403, 404, 500] select Problems.FromStatus(status))
            .Select(p => (string)p.ProblemDetails.Extensions["code"]!)
            .Except(["header-missing"]);
        Assert.All(problems, c => Assert.Contains($"Problem_{c}", English.Keys));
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

    [GeneratedRegex(@"\{\d\}")]
    private static partial Regex Argument();
}

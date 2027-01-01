//===============================================================================================================
// Name        : SetupTextsTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the texts of the installation assistants.
// Description : Both languages have the same texts, and every message of the code has its text.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.SetupTextsTests
//===============================================================================================================

using System.Collections;
using System.Globalization;
using System.Resources;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>An administrator never sees the name of a text, or a message in another language.</summary>
public partial class SetupTextsTests
{
    private static readonly string[] Projects = ["AegisEST.Installation", "AegisEST.Setup"];

    [Fact]
    public void French_has_the_same_texts_and_values_as_English()
    {
        var english = Read("");
        var french = Read("fr");
        Assert.Equal(english.Keys.Order(), french.Keys.Order());
        Assert.All(english, t => Assert.Equal(Values(t.Value), Values(french[t.Key])));

        static IEnumerable<string> Values(string text) => Value().Matches(text).Select(m => m.Value).Distinct().Order();
    }

    [Fact]
    public void Every_message_of_the_code_has_a_text()
    {
        var texts = Read("");
        var code = string.Concat(Projects.SelectMany(
            p => Directory.EnumerateFiles(Path.Combine(Sources(), p), "*.cs").Select(File.ReadAllText)));
        var used = Names(ProblemName(), "Problem.").Concat(Names(FindingName(), "Finding.")).Concat(Names(TextName(), ""))
            .Concat(Enum.GetNames<InstallationStep>().Select(s => $"Step.{s}"))
            .Concat(Enum.GetNames<FindingLevel>().Select(l => $"CheckResult.{l}"))
            .Concat(Names(PageName(), "Page."))
            .Concat(typeof(DomainSettings).GetProperties().SelectMany(p => new[] { $"Field.{p.Name}", $"Hint.{p.Name}" })).ToList();
        Assert.True(used.Count > 60, "The names are not found any more.");
        Assert.All(used, n => Assert.Contains(n, texts.Keys));

        IEnumerable<string> Names(Regex pattern, string prefix) => pattern.Matches(code).Select(m => prefix + m.Groups[1].Value);
    }

    private static Dictionary<string, string> Read(string language) =>
        new ResourceManager("AegisEST.Installation.Texts", typeof(ServerSettings).Assembly)
            .GetResourceSet(CultureInfo.GetCultureInfo(language), createIfNotExists: true, tryParents: false)!
            .Cast<DictionaryEntry>().ToDictionary(e => (string)e.Key, e => (string)e.Value!);

    private static string Sources([CallerFilePath] string file = "") => Path.Combine(Path.GetDirectoryName(file)!, "..", "..", "src");

    [GeneratedRegex(@"\{\d")]
    private static partial Regex Value();

    [GeneratedRegex(@"new(?: Problem)?\((?:nameof\([\w.]+\)|setting|name), ""(\w+)""")]
    private static partial Regex ProblemName();

    [GeneratedRegex(@"FindingLevel\.\w+, ""(\w+)""")]
    private static partial Regex FindingName();

    [GeneratedRegex(@"new Page\(""(\w+)""")]
    private static partial Regex PageName();

    [GeneratedRegex(@"Texts\.Get\(""([\w.]+)""")]
    private static partial Regex TextName();
}

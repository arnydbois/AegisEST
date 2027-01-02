//===============================================================================================================
// Name        : UnattendedTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the installation without a window.
// Description : Settings file, order of the checks, report and exit codes, with a work that changes nothing. The real work
//               is tried by ServerInstallationTests, DomainPreparationTests and InstallerTests.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.UnattendedTests
//===============================================================================================================

using System.Text.Json.Nodes;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>What a deployment tool gives and receives.</summary>
public sealed class UnattendedTests : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-");

    public void Dispose() => _folder.Delete(recursive: true);

    [Fact]
    public void Samples_are_accepted()
    {
        var file = Sample("server");
        var (settings, name) = file.Server(new());
        Assert.Empty(file.Problems);
        Assert.Empty(settings.Check());
        Assert.Equal(
            ("server", "pki-admin.example.com", "192.0.2.0/24, 198.51.100.7"), (file.Role, name, settings.GatewayNetworks));

        file = Sample("publisher");
        Assert.Empty(file.Publisher(new()).Check());
        Assert.Empty(file.Problems);

        file = Sample("domain");
        Assert.Empty(file.Domain(new()).Check());
        Assert.Empty(file.Problems);

        static SettingsFile Sample(string role) => SettingsFile.Open(Path.Combine(AppContext.BaseDirectory, "samples", $"setup-{role}.json"));
    }

    [Fact]
    public void Each_setting_of_the_assistants_can_be_in_the_file()
    {
        // A new setting that the file does not read would otherwise be forgotten.
        Read<ServerSettings>(f => f.Server(new()));
        Read<PublisherSettings>(f => f.Publisher(new()));
        Read<DomainSettings>(f => f.Domain(new()));

        static void Read<T>(Action<SettingsFile> read)
        {
            var names = typeof(T).GetProperties().Where(p => p.CanWrite).Select(p => SettingsFile.NameOf(p.Name)).ToList();
            var file = new SettingsFile(new JsonObject(names.Select(n => KeyValuePair.Create(n, (JsonNode?)0))).ToJsonString());
            read(file);
            Assert.NotEmpty(names);
            Assert.Equal(names.Order(), file.Problems.Where(p => p.Text == "BadType").Select(p => SettingsFile.NameOf(p.Setting)).Order());
            Assert.DoesNotContain(file.Problems, p => p.Text == "UnknownSetting");
        }
    }

    [Theory]
    [InlineData("", "true", "https://pki.example.com:8444/")]
    [InlineData("", "false", "")]
    [InlineData("", null, "")]
    [InlineData("https://old.example.com:8444/", null, "https://pki.example.com:8444/")]
    [InlineData("https://old.example.com:8444/", "false", "")]
    public void Shortcut_opens_the_web_interface(string current, string? setting, string expected)
    {
        var file = new SettingsFile($$"""{ "role": "server", "webName": "pki.example.com"{{(setting is null ? "" : $", \"desktopShortcut\": {setting}")}} }""");
        Assert.Equal(expected, file.Server(new() { DesktopShortcut = current }).Settings.DesktopShortcut);
        Assert.Empty(file.Problems);
        Assert.Equal(expected, WebShortcut.ReadAddress(WebShortcut.Content(expected, "icon.exe").Split("\r\n")));
    }

    [Theory]
    [InlineData("", "true", "pki.example.com")]
    [InlineData("old.example.com", null, "pki.example.com")]
    [InlineData("old.example.com", "false", "")]
    [InlineData("", null, "")]
    public void Windows_sign_in_follows_the_name(string current, string? setting, string expected)
    {
        var file = new SettingsFile($$"""{ "role": "server", "webName": "pki.example.com"{{(setting is null ? "" : $", \"windowsSignIn\": {setting}")}} }""");
        Assert.Equal(expected, file.Server(new() { WindowsSignIn = current }).Settings.WindowsSignIn);
        Assert.Empty(file.Problems);
    }

    [Theory]
    [InlineData("est.example.com", @"example.com\est")]
    [InlineData("est.lab.EXAMPLE.com", @"EXAMPLE.com\est.lab")]
    [InlineData("example.net", "example.net")]
    public void Trusted_site_is_found_again(string name, string path) =>
        Assert.Equal((path, name), (IntranetZone.PathOf(name), IntranetZone.NameOf(path)));

    [Fact]
    public void Shortcut_keeps_the_name_as_typed() =>
        Assert.Equal(("pki.EXAMPLE.com", ""), (WebShortcut.NameOf(WebShortcut.Address("pki.EXAMPLE.com", "[::]:8444")), WebShortcut.NameOf("")));

    [Theory]
    [InlineData("pki", false)]
    [InlineData("pki.example.com/\r\nIconFile=x", false)]
    [InlineData("pki.example.com", true)]
    public void Shortcut_needs_a_whole_name(string name, bool accepted) => Assert.Equal(
        accepted, !new ServerSettings { DesktopShortcut = WebShortcut.Address(name, "0.0.0.0:8444") }.Check().Any(p => p.Setting == "WebName"));

    [Fact]
    public void Missing_settings_keep_their_value()
    {
        var current = new ServerSettings
        {
            ControlAccount = @"EXAMPLE\est-control$", GatewayNetworks = "192.0.2.0/24, 198.51.100.7", Readers = [@"EXAMPLE\readers"],
        };
        var file = new SettingsFile("""{ "role": "server", "webCertificate": "01 23 ab", "administrators": ["EXAMPLE\\admins"] }""");
        Assert.Equivalent(
            current with { WebCertificate = "0123AB", Administrators = [@"EXAMPLE\admins"] }, file.Server(current).Settings, strict: true);
        Assert.Empty(file.Problems);
    }

    [Theory]
    [InlineData("""{ "role": "domain", "password": "x" }""", "password", "UnknownSetting")]
    [InlineData("""{ "role": "domain", "WebName": "pki.example.com" }""", "WebName", "UnknownSetting")]
    [InlineData("""{ "role": "domain", "readerGroup": "Readers" }""", "readerGroup", "BadType")]
    [InlineData("""{ "role": "domain", "readerGroup": { "name": "Readers", "exist": true } }""", "readerGroup", "BadType")]
    [InlineData("""{ "role": "domain", "webName": null }""", "webName", "BadType")]
    [InlineData("""{ "role": "domain", "role": "server" }""", "", "UnreadableSettings")]
    [InlineData("""{ "role": """, "", "UnreadableSettings")]
    [InlineData("[]", "", "UnreadableSettings")]
    public async Task Mistakes_in_the_file_are_refused(string content, string setting, string code)
    {
        var (exit, report) = await Run(content, file =>
        {
            file.Domain(new());
            return Work(_ => Assert.Fail("Nothing may change."));
        });
        Assert.Equal((2, "settingsRefused", false), (exit, (string?)report["result"], (bool)report["changed"]!));
        var problem = Assert.Single(report["problems"]!.AsArray())!;
        Assert.Equal((setting, code), ((string?)problem["setting"], (string?)problem["code"]));
        Assert.NotEqual("", (string?)problem["message"]);
    }

    [Fact]
    public async Task Unknown_role_and_missing_file_are_refused()
    {
        var (exit, report) = await Run("""{ "role": "other" }""", _ => null);
        Assert.Equal((2, "BadRole"), (exit, (string?)Assert.Single(report["problems"]!.AsArray())!["code"]));

        var output = Path.Combine(_folder.FullName, "other.json");
        Assert.Equal(2, await Unattended.RunAsync(["--unattended", output + ".missing", "--report", output], TextWriter.Null, _ => null));
        Assert.Contains("UnreadableSettings", await File.ReadAllTextAsync(output, TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--unattended", "settings.json")]
    [InlineData("--unattended", "settings.json", "--report")]
    [InlineData("--unattended", "settings.json", "--report", "report.json", "--chekc")]
    [InlineData("--unattended", "settings.json", "--report", "missing-folder/report.json")]
    public async Task Wrong_command_changes_nothing(params string[] arguments)
    {
        await using var error = new StringWriter();
        Assert.Equal(2, await Unattended.RunAsync(arguments, error, _ => throw new InvalidOperationException("Nothing may begin.")));
        Assert.NotEqual("", error.ToString());
    }

    [Fact]
    public async Task Changes_are_made_once_and_only_announced_by_a_check()
    {
        var applied = 0;
        var work = Work(_ => applied++) with { Pending = _ => applied > 0 ? [] : [InstallationStep.Firewall, InstallationStep.Start] };

        var (exit, report) = await Run("""{ "role": "server" }""", _ => work, "--check");
        Assert.Equal((0, 0, true, true), (exit, applied, (bool)report["check"]!, (bool)report["changed"]!));
        Assert.Equal(["firewall", "start"], report["changes"]!.AsArray().Select(c => (string?)c));

        (exit, report) = await Run("""{ "role": "server" }""", _ => work);
        Assert.Equal((0, 1, "succeeded", true), (exit, applied, (string?)report["result"], (bool)report["changed"]!));

        (exit, report) = await Run("""{ "role": "server" }""", _ => work);
        Assert.Equal((0, 1, false), (exit, applied, (bool)report["changed"]!));
    }

    [Fact]
    public async Task Warnings_are_reported_and_only_block_when_asked()
    {
        var applied = 0;
        var work = Work(_ => applied++) with { Verify = () => [new(FindingLevel.Warning, "UnknownName", "est.example.com")] };
        var (exit, report) = await Run("{}", _ => work, "--strict");
        Assert.Equal((3, 0, "prerequisiteMissing"), (exit, applied, (string?)report["result"]));

        (exit, report) = await Run("{}", _ => work);
        Assert.Equal((0, 1), (exit, applied));
        var finding = Assert.Single(report["findings"]!.AsArray())!;
        Assert.Equal(
            ("warning", "UnknownName", "est.example.com", "The DNS does not know the name est.example.com."),
            ((string?)finding["level"], (string?)finding["code"], (string?)finding["values"]![0], (string?)finding["message"]));
    }

    [Fact]
    public async Task Missing_prerequisite_blocks()
    {
        var work = Work(_ => Assert.Fail("Nothing may change.")) with { Verify = () => [new(FindingLevel.Error, "UsedPort", 443)] };
        var (exit, report) = await Run("{}", _ => work);
        Assert.Equal((3, 3, "443"), (exit, (int)report["exitCode"]!, (string?)report["findings"]![0]!["values"]![0]));

        (exit, report) = await Run("{}", _ => throw new InvalidDataException("control.json is not valid."));
        Assert.Equal((3, "UnreadableConfiguration"), (exit, (string?)report["findings"]![0]!["code"]));
    }

    [Fact]
    public async Task Failure_names_its_step_and_its_cause()
    {
        var (exit, report) = await Run("{}", _ => Work(progress =>
        {
            progress.Report(InstallationStep.Services);
            throw new InstallationException(InstallationStep.Services, new IOException("Access is denied."));
        }));
        Assert.Equal(
            (4, "stepFailed", true, "services", "Access is denied."),
            (exit, (string?)report["result"], (bool)report["changed"]!, (string?)report["failure"]!["step"], (string?)report["failure"]!["message"]));

        (exit, report) = await Run("{}", _ => Work(_ => throw new FormatException("A defect.")));
        Assert.Equal((1, "unexpectedError", false), (exit, (string?)report["result"], (bool)report["changed"]!));
    }

    [Theory]
    [InlineData("192.0.2.0/24, 198.51.100.7", "198.51.100.7/32;192.0.2.0/255.255.255.0", true)]
    [InlineData("2001:DB8::/32, LocalSubnet", "localsubnet 2001:db8:0::/32", true)]
    [InlineData("*", "192.0.2.0/24", false)]
    [InlineData("192.0.2.0/24", "192.0.2.0/25", false)]
    public void Networks_are_compared_whatever_their_form(string first, string second, bool same) =>
        Assert.Equal(same, Rules.SameNetworks(first, second));

    /// <summary>A role that has one thing to change.</summary>
    private static UnattendedWork Work(Action<IProgress<InstallationStep>> apply) => new(() => [], () => [], _ => [InstallationStep.Services], progress =>
    {
        apply(progress);
        return Task.CompletedTask;
    });

    private async Task<(int Exit, JsonNode Report)> Run(string content, Func<SettingsFile, UnattendedWork?> find, params string[] options)
    {
        var (settings, output) = (Path.Combine(_folder.FullName, "settings.json"), Path.Combine(_folder.FullName, "report.json"));
        await File.WriteAllTextAsync(settings, content, TestContext.Current.CancellationToken);
        var exit = await Unattended.RunAsync(["--unattended", settings, "--report", output, .. options], TextWriter.Null, find);
        return (exit, JsonNode.Parse(await File.ReadAllTextAsync(output, TestContext.Current.CancellationToken))!);
    }
}

//===============================================================================================================
// Name        : InstallerTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the Windows installer.
// Description : Installs, updates and removes the real MSI on a disposable Windows server. Skipped everywhere else.
// Usage       : Set AEGISEST_INSTALLERS to a folder with old.msi and new.msi, two versions of the installer, then
//               dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.InstallerTests
//===============================================================================================================

using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>The life of an installation, on a server that is thrown away after the tests.</summary>
public sealed class InstallerTests
{
    private const string Gateway = "AegisEST.Gateway";
    private const string EventLog = @"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\";

    private static readonly string? Installers = Environment.GetEnvironmentVariable("AEGISEST_INSTALLERS");

    private static readonly string Folder =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AegisEST");

    private const string Setup = @"setup\AegisEST.Setup.exe";

    private static int _runs;
    private static string _log = "";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact, SupportedOSPlatform("windows")]
    public async Task Server_role_is_installed_updated_and_removed()
    {
        Assert.SkipUnless(Installers is not null, "Needs the installer and a disposable Windows server.");
        await using var programs = new Programs();
        await Install("old.msi");
        foreach (var program in (string[])[@"control\AegisEST.Service.exe", @"gateway\AegisEST.Gateway.exe", @"cli\aegisest.exe", Setup])
        {
            Assert.True(File.Exists(Path.Combine(Folder, program)), program);
        }

        // The assistant opens in both languages, and gives back the values that it shows.
        Assert.Equal(0, (await Run(Path.Combine(Folder, Setup), "--pictures", Path.Combine(Installers!, "pictures"))).Code);

        // Without a window, it gives an exit code and a report. This server has no domain, so it stops before any change.
        Assert.Equal((2, "settingsRefused", "NoCertificate"), await Unattend("server", "problems", ("webCertificate", "")));
        Assert.Equal((3, "prerequisiteMissing", "UnknownAccount"), await Unattend("server", "findings"));
        Assert.Equal((3, "prerequisiteMissing", "MissingProgram"), await Unattend("publisher", "findings"));
        Assert.Equal((3, "prerequisiteMissing", "NoDomain"), await Unattend("domain", "findings"));
        Assert.False(Directory.Exists(@"C:\ProgramData\AegisEST"));

        // The other role is for another server, and the services wait for their account.
        Assert.False(Directory.Exists(Path.Combine(Folder, "publisher")));
        Assert.NotEqual(0, (await Run("sc.exe", "query", Gateway)).Code);
        Assert.Equal(0, (await Run("reg.exe", "query", EventLog + Gateway, "/v", "EventMessageFile")).Code);

        var configuration = await Configure(programs);
        var command = Command(Folder, configuration);
        await Check("sc.exe", "create", Gateway, "binPath=", command, "DisplayName=", "Chosen by an administrator");
        await Check("sc.exe", "start", Gateway);
        await Answers();

        // The assistant creates this file. An update keeps it, and the removal deletes it.
        var shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "AegisEST.url");
        await File.WriteAllTextAsync(shortcut, "[InternetShortcut]", Cancellation);
        IntranetZone.Write("est.example.com");

        // The update stops the service, keeps its settings, and starts it again.
        await Install("new.msi");
        await Answers();
        var service = await Run("sc.exe", "qc", Gateway);
        Assert.Contains("Chosen by an administrator", service.Output, StringComparison.Ordinal);
        Assert.Contains(configuration, service.Output, StringComparison.Ordinal);
        Assert.False(Directory.Exists(Path.Combine(Folder, "publisher")));

        Assert.True(File.Exists(shortcut));
        Assert.Equal("est.example.com", IntranetZone.Read());

        // Going back to an older version could damage the database.
        Assert.NotEqual(0, await Msi("/i", "old.msi"));
        await Answers();

        Assert.Equal(0, await Msi("/x", "new.msi"));
        Assert.False(Directory.Exists(Folder));
        Assert.NotEqual(0, (await Run("sc.exe", "query", Gateway)).Code);
        Assert.NotEqual(0, (await Run("reg.exe", "query", EventLog + Gateway)).Code);
        Assert.True(File.Exists(configuration));
        Assert.False(File.Exists(shortcut));
        foreach (var map in (string[])["Domains", "EscDomains"])
        {
            Assert.NotEqual(0, (await Run("reg.exe", "query", IntranetZone.Map + map + @"\example.com\est", "/v", "https")).Code);
        }
    }

    [Fact]
    public async Task A_service_of_another_folder_does_not_stop_the_installation()
    {
        Assert.SkipUnless(Installers is not null, "Needs the installer and a disposable Windows server.");
        await using var programs = new Programs();
        var configuration = await Configure(programs);

        // An installation by hand was deleted, but Windows still knows its service.
        await Check("sc.exe", "create", Gateway, "binPath=", Command(@"C:\AegisEST deleted", configuration));
        await Install("old.msi");
        Assert.False(await ReportsService());

        // The same after an update, when the assistant was never used.
        await Install("new.msi");
        Assert.False(await ReportsService());
        Assert.Equal(0, await Msi("/x", "new.msi"));
        Assert.NotEqual(0, (await Run("sc.exe", "query", Gateway)).Code);

        // An installation by hand that works keeps working, until the assistant moves it.
        await Install("old.msi");
        var other = programs.In("by hand");
        Directory.CreateDirectory(Path.Combine(other, "gateway"));
        foreach (var file in Directory.GetFiles(Path.Combine(Folder, "gateway")))
        {
            File.Copy(file, Path.Combine(other, "gateway", Path.GetFileName(file)));
        }

        await Check("sc.exe", "create", Gateway, "binPath=", Command(other, configuration));
        await Check("sc.exe", "start", Gateway);
        await Answers();
        await Install("new.msi");
        await Answers();
        Assert.Contains(other, (await Run("sc.exe", "qc", Gateway)).Output, StringComparison.Ordinal);
        Assert.Equal(0, await Msi("/x", "new.msi"));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task Publisher_role_is_installed_alone_in_a_chosen_folder()
    {
        Assert.SkipUnless(Installers is not null, "Needs the installer and a disposable Windows server.");
        var chosen = Path.Combine(@"C:\", "AegisEST chosen");
        Assert.NotEqual(0, await Msi("/i", "old.msi", "ADDLOCAL=Publisher", @"INSTALLFOLDER=C:\"));
        await Install("old.msi", "ADDLOCAL=Publisher", $"INSTALLFOLDER={chosen}");
        var program = Path.Combine(chosen, "publisher", "AegisEST.CrlPublisher.exe");
        Assert.True(File.Exists(program));
        Assert.True(File.Exists(Path.Combine(chosen, Setup)));
        Assert.False(Directory.Exists(Path.Combine(chosen, "gateway")));

        // The folder could be open to everyone: nobody else may replace the program of a service.
        Assert.Equal([], Writers(chosen));
        Assert.Equal([], Writers(program));

        // The update keeps the folder and the role without being told.
        await Install("new.msi");
        Assert.True(File.Exists(program));
        Assert.Equal([], Writers(program));
        Assert.False(Directory.Exists(Folder));
        Assert.Equal(0, await Msi("/x", "new.msi"));
        Assert.False(File.Exists(program));
    }

    [Fact]
    public async Task Preparation_of_the_domain_is_installed_alone()
    {
        Assert.SkipUnless(Installers is not null, "Needs the installer and a disposable Windows server.");
        await Install("old.msi", "ADDLOCAL=Domain");
        Assert.Equal(["setup"], Directory.GetDirectories(Folder).Select(Path.GetFileName));
        var menu = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        Assert.Equal(["Prepare the domain for AegisEST.lnk"], Directory.GetFiles(menu, "*AegisEST*").Select(Path.GetFileName));
        Assert.Equal(0, await Msi("/x", "old.msi"));
        Assert.False(Directory.Exists(Folder));
    }

    /// <summary>Writes the configuration of a gateway that can start on this server.</summary>
    private static async Task<string> Configure(Programs programs)
    {
        var configuration = programs.In("gateway.json");
        await File.WriteAllTextAsync(configuration, JsonSerializer.Serialize(new
        {
            listen = "127.0.0.1:18445",
            certificate = new { certificateFile = programs.In("server.pem"), keyFile = programs.In("server.key") },
            authority = new { adcs = @"unused\unused" },
            channel = new { address = programs.Channel.Address },
        }), Cancellation);
        return configuration;
    }

    /// <summary>Command of the service of the gateway, for the programs of a folder.</summary>
    private static string Command(string folder, string configuration) =>
        $"\"{Path.Combine(folder, "gateway", Gateway + ".exe")}\" --config \"{configuration}\"";

    /// <summary>Lists the accounts that can change a file or a folder, besides the system and the administrators.</summary>
    [SupportedOSPlatform("windows")]
    private static List<string> Writers(string path)
    {
        const FileSystemRights reading = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        FileSystemSecurity rights = Directory.Exists(path)
            ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        return
        [
            .. rights.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .Where(r => r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & ~reading) != 0)
                .Select(r => (SecurityIdentifier)r.IdentityReference)
                .Where(s => !s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !s.IsWellKnown(WellKnownSidType.LocalSystemSid))
                .Select(s => s.Value),
        ];
    }

    private static async Task Install(string file, params string[] properties) =>
        Assert.Equal(0, await Msi("/i", file, properties));

    /// <summary>Runs Windows Installer without any window. Its logs stay next to the installers.</summary>
    private static async Task<int> Msi(string action, string file, params string[] properties)
    {
        var log = Path.Combine(Installers!, $"{Interlocked.Increment(ref _runs)}{action[1]}-{file}.log");
        _log = log;

        // msiexec wants the quotes inside each property, which the usual way to give arguments does not do.
        var line = $"{action} \"{Path.Combine(Installers!, file)}\" /qn /norestart /l*v \"{log}\" "
            + string.Join(' ', properties.Select(p => p.Replace("=", "=\"", StringComparison.Ordinal) + "\""));
        using var process = Process.Start(new ProcessStartInfo("msiexec.exe", line))!;
        await process.WaitForExitAsync(Cancellation);
        return process.ExitCode;
    }

    /// <summary>Whether the last run could not start a service. Without a window, Windows Installer ignores this error, which
    /// only its log shows. With a window, the administrator must answer it.</summary>
    private static async Task<bool> ReportsService() =>
        (await File.ReadAllTextAsync(_log, Cancellation)).Contains(" 1920.", StringComparison.Ordinal);

    /// <summary>Waits until the gateway accepts connections.</summary>
    private static async Task Answers()
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync("127.0.0.1", 18445, Cancellation);
                return;
            }
            catch (SocketException) when (attempt < 60)
            {
                await Task.Delay(500, Cancellation);
            }
        }
    }

    /// <summary>Runs the real program with a sample, as a deployment tool does.</summary>
    /// <param name="role">Role of the sample.</param>
    /// <param name="list">List of the report to read.</param>
    /// <param name="changes">Settings to change in the sample.</param>
    /// <returns>Exit code, result, and the first code of the list.</returns>
    private static async Task<(int Code, string? Result, string? First)> Unattend(string role, string list, params (string Name, string Value)[] changes)
    {
        var settings = JsonNode.Parse(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "samples", $"setup-{role}.json"), Cancellation))!;
        foreach (var (name, value) in changes)
        {
            settings[name] = value;
        }

        var (file, report) = (Path.Combine(Installers!, "settings.json"), Path.Combine(Installers!, "report.json"));
        await File.WriteAllTextAsync(file, settings.ToJsonString(), Cancellation);
        var (code, _) = await Run(Path.Combine(Folder, Setup), "--unattended", file, "--report", report);
        var content = JsonNode.Parse(await File.ReadAllTextAsync(report, Cancellation))!;
        return (code, (string?)content["result"], (string?)content[list]!.AsArray().First(f => (string?)f!["level"] is null or "error")!["code"]);
    }

    private static async Task Check(string program, params string[] arguments)
    {
        var (code, output) = await Run(program, arguments);
        Assert.True(code == 0, output);
    }

    private static async Task<(int Code, string Output)> Run(string program, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true })!;
        var output = await process.StandardOutput.ReadToEndAsync(Cancellation);
        await process.WaitForExitAsync(Cancellation);
        return (process.ExitCode, output);
    }
}

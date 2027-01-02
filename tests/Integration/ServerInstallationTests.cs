//===============================================================================================================
// Name        : ServerInstallationTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Test of the work of the installation assistant on a real Windows server.
// Description : Installs the EST server with two accounts of Windows that have no password, as a gMSA. Then checks the
//               rights, the firewall and the services. Skipped everywhere but on a disposable server.
// Usage       : AEGISEST_DISPOSABLE_SERVER=1 dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.ServerInstallationTests
//===============================================================================================================

using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>Whole installation, then a change, on a server that is thrown away after the tests.</summary>
[Collection(WindowsServicesTests.Names)]
public sealed class ServerInstallationTests : IDisposable
{
    private const string Control = "AegisEST.Service";
    private const string Gateway = "AegisEST.Gateway";
    private const string Publisher = "AegisEST.CrlPublisher";
    private const string ControlAccount = @"NT AUTHORITY\NetworkService";
    private const string GatewayAccount = @"NT AUTHORITY\LocalService";

    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("aegisest-");
    private readonly List<X509Certificate2> _certificates = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string Root => Path.Combine(_folder.FullName, "AegisEST");

    public void Dispose()
    {
        if (OperatingSystem.IsWindows() && _certificates.Count > 0)
        {
            foreach (var name in new[] { Gateway, Control })
            {
                // Without this, the recovery would start the program again.
                Run("sc.exe", "failure", name, "reset=", "0", "actions=", "");
                Run("sc.exe", "stop", name);
                Run("sc.exe", "delete", name);
            }

            Run("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=AegisEST EST");
            Run("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=AegisEST Web");
            IntranetZone.Write("");
            File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "AegisEST.url"));
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine, OpenFlags.ReadWrite);
            _certificates.ForEach(store.Remove);

            // The files of a program are free a little after its stop.
            Thread.Sleep(2000);
        }

        _folder.Delete(recursive: true);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task Server_is_installed_then_changed()
    {
        Assert.SkipUnless(WindowsServicesTests.IsDisposable, "Needs a disposable Windows server.");
        var web = AddCertificate("web", RSA.Create(3072));
        var devices = AddCertificate("devices", ECDsa.Create(ECCurve.NamedCurves.nistP384));
        var first = ServerInstallation.Find(Root);
        Assert.False(first.Exists);
        var settings = new ServerSettings
        {
            ControlAccount = ControlAccount,
            GatewayAccount = GatewayAccount,
            Authority = @"unused\unused",
            GatewayListen = "127.0.0.1:18446",
            GatewayCertificate = devices,
            GatewayNetworks = "192.0.2.0/24, 198.51.100.7",
            WebListen = "127.0.0.1:18447",
            WebCertificate = web,
            WebNetworks = "*",
            DesktopShortcut = "https://est.example.com:18447/",
            WindowsSignIn = "est.example.com",
            Administrators = [@"BUILTIN\Administrators"],
            Database = Path.Combine(Root, @"data\aegisest.db"),
            ControlLogs = Path.Combine(Root, @"logs\control"),
            GatewayLogs = Path.Combine(Root, @"logs\gateway"),
        };
        Assert.Equal(ServerInstallation.Steps.Skip(1), Pending(first, settings));
        var steps = await Apply(first, settings);
        Assert.Equal(ServerInstallation.Steps, steps);

        // The same settings have nothing to change, whatever the form of the networks.
        Assert.Equal([], Pending(ServerInstallation.Find(Root), settings with { GatewayNetworks = "198.51.100.7/32, 192.0.2.0/24" }));

        // Each program shows its own certificate: its account can read the key.
        Assert.Equal(devices, await Certificate(18446));
        Assert.Equal(web, await Certificate(18447));

        // Each folder and each file is only open to the program that uses it.
        Assert.Equal([], Others(new DirectoryInfo(Root).GetAccessControl()));
        Assert.Equal([ControlAccount], Others(new DirectoryInfo(settings.DataFolder).GetAccessControl()));
        Assert.Equal([ControlAccount], Others(new FileInfo(settings.Database).GetAccessControl()));
        Assert.Equal([GatewayAccount], Others(new DirectoryInfo(settings.GatewayLogs).GetAccessControl()));
        Assert.Equal([ControlAccount], Others(new FileInfo(Path.Combine(Root, "control.json")).GetAccessControl()));
        Assert.Equal([GatewayAccount], Others(new FileInfo(Path.Combine(Root, "gateway.json")).GetAccessControl()));

        // Right to start and stop the gateway, and recovery of the control program.
        Assert.Contains("(A;;LCRPWP;;;NS)", Run("sc.exe", "sdshow", Gateway), StringComparison.Ordinal);
        Assert.Contains("RESTART", Run("sc.exe", "qfailure", Control), StringComparison.Ordinal);

        // Opened again, the assistant shows what is installed, and changes it.
        var second = ServerInstallation.Find(Root);
        Assert.True(second.Exists);
        Assert.Equivalent(settings with { GatewayNetworks = "192.0.2.0/24, 198.51.100.7" }, second.Settings, strict: true);
        var changed = second.Settings with { GatewayListen = "127.0.0.1:18448", WebNetworks = "192.0.2.0/24" };
        Assert.Equal(
            [InstallationStep.Stop, InstallationStep.Configuration, InstallationStep.Firewall, InstallationStep.Start], Pending(second, changed));
        await Apply(second, changed);
        Assert.Equal([], Pending(ServerInstallation.Find(Root), changed));
        Assert.Equal(devices, await Certificate(18448));
        Assert.Equal("192.0.2.0/24", ServerInstallation.Find(Root).Settings.WebNetworks);
        Assert.Single(Run("sc.exe", "sdshow", Gateway).Split("(A;;LCRPWP;;;NS)")[1..]);

        // The shortcut is on the desktop of every user, and can be removed.
        var shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "AegisEST.url");
        Assert.Contains("URL=https://est.example.com:18447/", await File.ReadAllLinesAsync(shortcut, Cancellation));
        changed = changed with { DesktopShortcut = "" };
        Assert.Equal([InstallationStep.Stop, InstallationStep.Shortcut, InstallationStep.Start], Pending(ServerInstallation.Find(Root), changed));
        await Apply(ServerInstallation.Find(Root), changed);
        Assert.False(File.Exists(shortcut));

        // So are the sites to which the browsers give the Windows session.
        Assert.Equal(1, Zone("est.example.com"));
        foreach (var site in (string[])["est.lab.EXAMPLE.com", "est.example.co.uk", "example.net", ""])
        {
            changed = changed with { WindowsSignIn = site };
            Assert.Equal([InstallationStep.Stop, InstallationStep.Trust, InstallationStep.Start], Pending(ServerInstallation.Find(Root), changed));
            await Apply(ServerInstallation.Find(Root), changed);
            Assert.Equal(site, ServerInstallation.Find(Root).Settings.WindowsSignIn);
            Assert.True(site.Length == 0 || Zone(site) == 1, site);
            Assert.NotEqual(1, Zone("est.example.com"));
        }

        // A mistake is told with its step, before anything stops.
        var wrong = await Assert.ThrowsAsync<InstallationException>(
            () => Apply(ServerInstallation.Find(Root), second.Settings with { ControlAccount = @"UNKNOWN\nobody$" }));
        Assert.Contains("nobody$", wrong.Message, StringComparison.Ordinal);
        Assert.Equal(devices, await Certificate(18448));

        // A change made by hand is found, and so is a service that does not run.
        var logs = new DirectoryInfo(settings.GatewayLogs);
        var rights = logs.GetAccessControl();
        rights.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Read, AccessControlType.Allow));
        logs.SetAccessControl(rights);
        Assert.Equal([InstallationStep.Stop, InstallationStep.Folders, InstallationStep.Start], Pending(ServerInstallation.Find(Root), changed));
        await Apply(ServerInstallation.Find(Root), changed);
        WindowsServices.Stop(Gateway);
        Assert.Equal([InstallationStep.Start], Pending(ServerInstallation.Find(Root), changed));

        // The assistant never changes the rights of a folder that something else uses.
        Assert.Contains(second.Check(second.Settings with { ControlLogs = Environment.SystemDirectory }), p => p.Text == "UsedFolder");
        Assert.Contains(second.Check(second.Settings with { Database = @"D:\other\aegisest.db" }), p => p.Text == "FixedFolder");
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task Publisher_is_installed_then_changed()
    {
        Assert.SkipUnless(WindowsServicesTests.IsDisposable, "Needs a disposable Windows server.");
        var settings = new PublisherSettings
        {
            PublisherAccount = GatewayAccount,
            Authority = @"unused\unused",
            PublisherLogs = Path.Combine(Root, @"logs\publisher"),
        };
        try
        {
            var steps = new Steps();
            Assert.Equal(
                [InstallationStep.Folders, InstallationStep.Configuration, InstallationStep.Services, InstallationStep.Start],
                PublisherInstallation.Find(Root).PendingIn(AppContext.BaseDirectory, settings));
            await PublisherInstallation.Find(Root).ApplyInAsync(AppContext.BaseDirectory, settings, steps, Cancellation);
            Assert.Equal(steps.Order(), steps);
            Assert.Contains("RUNNING", Run("sc.exe", "query", Publisher), StringComparison.Ordinal);
            Assert.Equal([GatewayAccount], Others(new FileInfo(Path.Combine(Root, "publisher.json")).GetAccessControl()));
            Assert.Equal([GatewayAccount], Others(new DirectoryInfo(settings.PublisherLogs).GetAccessControl()));

            // The program reads the file, and writes its own log.
            Assert.NotEmpty(Directory.GetFiles(settings.PublisherLogs));

            var second = PublisherInstallation.Find(Root);
            Assert.Equal(settings, second.Settings);
            Assert.Equal([], second.PendingIn(AppContext.BaseDirectory, settings));
            await second.ApplyInAsync(
                AppContext.BaseDirectory, second.Settings with { PublisherAccount = ControlAccount }, new Steps(), Cancellation);
            Assert.Equal(ControlAccount, PublisherInstallation.Find(Root).Settings.PublisherAccount, ignoreCase: true);

            // The log of the day already existed: it now belongs to the new account, and no longer to the previous one.
            var log = new FileInfo(Assert.Single(Directory.GetFiles(settings.PublisherLogs)));
            Assert.Equal([ControlAccount], Others(log.GetAccessControl()));
        }
        finally
        {
            Run("sc.exe", "stop", Publisher);
            Run("sc.exe", "delete", Publisher);
            await Task.Delay(2000, CancellationToken.None);
        }
    }

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<InstallationStep> Pending(ServerInstallation installation, ServerSettings settings) =>
        installation.Pending(settings, AppContext.BaseDirectory, AppContext.BaseDirectory);

    /// <summary>Applies settings with the programs of these tests, which are all in one folder.</summary>
    [SupportedOSPlatform("windows")]
    private static async Task<List<InstallationStep>> Apply(ServerInstallation installation, ServerSettings settings)
    {
        var steps = new Steps();
        await installation.ApplyAsync(settings, AppContext.BaseDirectory, AppContext.BaseDirectory, steps, Cancellation);
        return steps;
    }

    /// <summary>Creates a certificate in the store of the computer, as an administrator would.</summary>
    private string AddCertificate(string name, AsymmetricAlgorithm key)
    {
        using (key)
        {
            var request = key is RSA rsa
                ? new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : new CertificateRequest($"CN={name}", (ECDsa)key, HashAlgorithmName.SHA384);
            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            var kept = X509CertificateLoader.LoadPkcs12(
                created.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine, OpenFlags.ReadWrite);
            store.Add(kept);
            _certificates.Add(kept);
            return kept.Thumbprint;
        }
    }

    /// <summary>Thumbprint of the certificate that a program shows on a port.</summary>
    private static async Task<string> Certificate(int port)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port, Cancellation);
                await using var tls = new SslStream(client.GetStream());
                await tls.AuthenticateAsClientAsync(
                    new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate is not null },
                    Cancellation);
                return tls.RemoteCertificate!.GetCertHashString();
            }
            catch (SocketException) when (attempt < 40)
            {
                await Task.Delay(500, Cancellation);
            }
        }
    }

    /// <summary>Accounts that have a right, without the administrators and the system.</summary>
    [SupportedOSPlatform("windows")]
    private static List<string> Others(FileSystemSecurity rights) =>
    [
        .. rights.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => (SecurityIdentifier)r.IdentityReference)
            .Where(s => !s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !s.IsWellKnown(WellKnownSidType.LocalSystemSid))
            .Select(s => s.IsWellKnown(WellKnownSidType.NetworkServiceSid) ? ControlAccount
                : s.IsWellKnown(WellKnownSidType.LocalServiceSid) ? GatewayAccount : s.Value),
    ];

    private static string Run(string program, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true })!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return output;
    }

    /// <summary>Keeps the steps in the order in which they are reported.</summary>
    private sealed class Steps : List<InstallationStep>, IProgress<InstallationStep>
    {
        public void Report(InstallationStep value) => Add(value);
    }

    /// <summary>
    /// Asks Windows for the zone of a site, as the browsers do. The local intranet is 1. A program reads the zones once:
    /// each question needs a new one, as a browser must be opened again.
    /// </summary>
    private static int Zone(string site)
    {
        var script = $$"""
            Add-Type -TypeDefinition @'
            using System;
            using System.Runtime.InteropServices;
            [ComImport, Guid("79eac9ee-baf9-11ce-8c82-00aa004ba90b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
            public interface IManager
            {
                [PreserveSig] int SetSecuritySite(IntPtr site);
                [PreserveSig] int GetSecuritySite(out IntPtr site);
                [PreserveSig] int MapUrlToZone([MarshalAs(UnmanagedType.LPWStr)] string url, out int zone, int flags);
            }
            public static class Zones
            {
                public static int Of(string url)
                {
                    int zone;
                    var type = Type.GetTypeFromCLSID(new Guid("7b8a2d94-0ac9-11d1-896c-00c04fb6bfc4"));
                    Marshal.ThrowExceptionForHR(((IManager)Activator.CreateInstance(type)).MapUrlToZone(url, out zone, 0));
                    return zone;
                }
            }
            '@
            "zone=" + [Zones]::Of("https://{{site}}:18447/")
            """;
        var output = Run("powershell.exe", "-NoProfile", "-EncodedCommand", Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script)));
        return int.Parse(output.Split("zone=")[1].Trim(), System.Globalization.CultureInfo.InvariantCulture);
    }
}

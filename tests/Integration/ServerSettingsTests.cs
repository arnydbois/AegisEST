//===============================================================================================================
// Name        : ServerSettingsTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the values entered in the installation assistant.
// Description : Rules of each value, and configuration files that the programs themselves must be able to read.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.ServerSettingsTests
//===============================================================================================================

using AegisEST.API;
using AegisEST.Channel;
using AegisEST.Gateway;
using AegisEST.Installation;
using AegisEST.Service;

namespace AegisEST.Tests.Integration;

/// <summary>Settings of the EST server, before anything is changed on Windows.</summary>
public class ServerSettingsTests
{
    private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    private static ServerSettings Valid => new()
    {
        ControlAccount = @"EXAMPLE\est-control$",
        GatewayAccount = @"EXAMPLE\est-gateway$",
        Authority = @"ca.example.com\Example CA",
        GatewayCertificate = Thumbprint,
        GatewayNetworks = "192.0.2.0/24, 198.51.100.7",
        WebCertificate = Thumbprint,
        WebNetworks = "*",
        Administrators = [@"EXAMPLE\pki admins"],
    };

    [Fact]
    public void Complete_settings_have_no_problem() => Assert.Empty(Valid.Check());

    [Fact]
    public void Each_wrong_value_is_named()
    {
        Refused(Valid with { ControlAccount = @"EXAMPLE\est-control" }, "ControlAccount", "BadGmsa");
        Refused(Valid with { GatewayAccount = "est-gateway$" }, "GatewayAccount", "BadGmsa");
        Refused(Valid with { GatewayAccount = @"example\EST-control$" }, "GatewayAccount", "SameAccount");
        Refused(Valid with { Authority = "ca.example.com" }, "Authority", "BadAuthority");
        Refused(Valid with { GatewayListen = "192.0.2.1" }, "GatewayListen", "BadListen");
        Refused(Valid with { WebListen = "est.example.com:8444" }, "WebListen", "BadListen");
        Refused(Valid with { WebListen = "192.0.2.1:443" }, "WebListen", "SamePort");
        Refused(Valid with { WebCertificate = "" }, "WebCertificate", "NoCertificate");
        Refused(Valid with { GatewayNetworks = " , " }, "GatewayNetworks", "NoNetwork");
        Refused(Valid with { WebNetworks = "192.0.2.0/24, 10" }, "WebNetworks", "BadNetwork");
        Refused(Valid with { Administrators = [] }, "Administrators", "NoAdministrator");
        Refused(Valid with { Readers = ["everyone"] }, "Readers", "BadMember");
    }

    [Theory]
    [InlineData(@"D:\aegisest.db")]
    [InlineData(@"\\server\share\aegisest.db")]
    [InlineData(@"D:\AegisEST\..\Windows\aegisest.db")]
    [InlineData(@"data\aegisest.db")]
    public void Data_only_goes_to_a_folder_of_the_server(string database) =>
        Refused(Valid with { Database = database }, "Database", "BadFolder");

    [Fact]
    public void Each_program_has_folders_of_its_own() =>
        Refused(Valid with { GatewayLogs = Valid.DataFolder + @"\logs" }, "GatewayLogs", "SharedFolder");

    [Theory]
    [InlineData(@"C:\Program Files\AegisEST", @"C:\ProgramData\AegisEST")]
    [InlineData(@"D:\AegisEST", @"D:\AegisEST-data")]
    [InlineData(@"e:\Programs\AegisEST", @"e:\AegisEST-data")]
    [InlineData(@"\\server\share\AegisEST", @"C:\ProgramData\AegisEST")]
    public void Data_goes_to_the_disk_of_the_programs(string programs, string expected)
    {
        var folder = ServerSettings.FolderFor(programs);
        Assert.Equal(expected, folder);
        var settings = ServerConfiguration.Parse(null, null).Read(folder);
        Assert.All([settings.Database, settings.ControlLogs, settings.GatewayLogs], p => Assert.StartsWith(expected + @"\", p, StringComparison.Ordinal));
        Assert.Empty((Valid with { Database = settings.Database, ControlLogs = settings.ControlLogs, GatewayLogs = settings.GatewayLogs }).Check());
    }

    [Fact]
    public void Two_addresses_can_share_a_port() =>
        Assert.Empty((Valid with { GatewayListen = "192.0.2.1:443", WebListen = "192.0.2.2:443" }).Check());

    [Fact]
    public void Programs_read_the_files_that_the_assistant_writes()
    {
        var (control, gateway) = ServerConfiguration.Parse(null, null).Write(Valid);
        var read = Open<ControlOptions>(control);
        Assert.Equal(@"C:\ProgramData\AegisEST\data\aegisest.db", read.Database);
        Assert.Equal(Valid.GatewayAccount, read.Channel.PeerAccount);
        Assert.Equal(Valid.Authority, read.Authority!.Adcs);
        Assert.Equal(Valid.ControlLogs, read.Logs!.Folder);
        Assert.Equal("0.0.0.0:8444", read.Administration!.Listen);
        Assert.Equal(Valid.Administrators, read.Administration.Roles[Role.Administrator]);
        Assert.Equal(Thumbprint, read.Administration.Certificate.Thumbprint);

        var devices = Open<GatewayOptions>(gateway);
        Assert.Equal("0.0.0.0:443", devices.Listen);
        Assert.Equal(Valid.ControlAccount, devices.Channel.PeerAccount);
        Assert.Equal(read.Channel.Address, devices.Channel.Address);
        Assert.Equal(Valid.GatewayLogs, devices.Logs!.Folder);

        // Opened again, the assistant shows the same values. The networks are in the firewall.
        var again = ServerConfiguration.Parse(control, gateway).Read() with
        {
            GatewayNetworks = Valid.GatewayNetworks,
            WebNetworks = Valid.WebNetworks,
        };
        Assert.Equivalent(Valid, again, strict: true);
    }

    [Fact]
    public void Settings_that_the_assistant_does_not_know_are_kept()
    {
        var current = ServerConfiguration.Parse(
            """
            {
              // Written by hand.
              "database": "D:\\est\\old.db",
              "channel": { "address": "chosen" },
              "crls": ["http://pki.example.com/example-ca.crl"],
              "auditRetentionDays": 365,
              "logs": { "folder": "D:\\logs", "keptDays": 90 },
              "administration": {
                "listen": "192.0.2.1:8444",
                "certificate": { "certificateFile": "web.pem", "keyFile": "web.key" },
                "clients": [{ "name": "tool", "fingerprint": "sha-256:00", "roles": ["reader"] }],
              },
            }
            """,
            null);
        Assert.Equal((false, true), current.KeepsFiles);
        var settings = Valid with { WebCertificate = "", Database = current.Read().Database, ControlLogs = current.Read().ControlLogs };
        Assert.Empty(settings.Check(current.KeepsFiles));
        Assert.NotEmpty(settings.Check());

        var control = Open<ControlOptions>(current.Write(settings).Control);
        Assert.Equal(@"D:\est\old.db", control.Database);
        Assert.Equal("chosen", control.Channel.Address);
        Assert.Equal(["http://pki.example.com/example-ca.crl"], control.Crls);
        Assert.Equal(365, control.AuditRetentionDays);
        Assert.Equal(90, control.Logs!.KeptDays);
        Assert.Equal("web.pem", control.Administration!.Certificate.CertificateFile);
        Assert.Equal("tool", Assert.Single(control.Administration.Clients).Name);
    }

    [Theory]
    [InlineData("192.0.2.0/255.255.255.0", "192.0.2.0/24")]
    [InlineData("192.0.2.7/255.255.255.255", "192.0.2.7")]
    [InlineData("2001:db8::/64", "2001:db8::/64")]
    [InlineData("LocalSubnet", "LocalSubnet")]
    public void Networks_of_the_firewall_are_shown_as_they_were_entered(string found, string shown) =>
        Assert.Equal(shown, Rules.Shorten(found));

    [Theory]
    [InlineData("{ ")]
    [InlineData("[]")]
    [InlineData("null")]
    public void A_damaged_file_is_not_replaced(string content) =>
        Assert.Contains("gateway.json", Assert.Throws<InvalidDataException>(() => ServerConfiguration.Parse(null, content)).Message, StringComparison.Ordinal);

    private static void Refused(ServerSettings settings, string name, string text)
    {
        var problem = Assert.Single(settings.Check());
        Assert.Equal((name, text), (problem.Setting, problem.Text));
    }

    private static T Open<T>(string content)
    {
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, content);
            return ConfigurationFile.Read<T>(file);
        }
        finally
        {
            File.Delete(file);
        }
    }
}

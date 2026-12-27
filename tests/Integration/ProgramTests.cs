//===============================================================================================================
// Name        : ProgramTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the gateway and the control program together.
// Description : Enrollment and renewal as a device does them, restart, protection of the channel, and
//               configuration files.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.ProgramTests
//===============================================================================================================

using System.Net;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Channel;
using AegisEST.Gateway;
using AegisEST.Revocation;
using AegisEST.Security;
using AegisEST.Service;
using AegisEST.Tests.Unit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace AegisEST.Tests.Integration;

/// <summary>Both programs together: enrollment, renewal, configuration, and protection of the channel.</summary>
public sealed class ProgramTests : IAsyncDisposable
{
    private readonly Programs _programs = new();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public ValueTask DisposeAsync() => _programs.DisposeAsync();

    [Fact]
    public async Task Imported_device_enrolls_and_renews_through_both_programs()
    {
        Assert.Equal(0, (await _programs.Import(Programs.Inventory)).Code);
        await File.WriteAllBytesAsync(_programs.In("ca.crl"), _programs.Authority.Crl(1), Cancellation);
        await _programs.StartControl(_programs.In("ca.crl"));
        var address = await _programs.StartGateway();

        // The code is created while the control process runs.
        using var key = World.NewKey();
        using var client = _programs.Client(address);
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", World.Request(key), await _programs.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var first = Assert.Single(await _programs.Read(s => s.ListActiveCertificates()));

        using var newKey = World.NewKey();
        using var identity = await _programs.Identity(key);
        using var renewing = _programs.Client(address, identity);
        Assert.Equal(HttpStatusCode.OK, await Programs.Renew(renewing, World.Request(newKey)));
        Assert.NotEqual(
            first.Thumbprint, Assert.Single(await _programs.Read(s => s.ListActiveCertificates())).Thumbprint);
    }

    [Fact]
    public async Task Without_a_crl_the_control_program_refuses_renewals()
    {
        await _programs.Import(Programs.Inventory);
        await _programs.StartControl();
        var address = await _programs.StartGateway();
        using var key = World.NewKey();
        using var client = _programs.Client(address);
        var response = await client.SendAsync(
            Programs.Post("simpleenroll", World.Request(key), await _programs.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var identity = await _programs.Identity(key);
        using var renewing = _programs.Client(address, identity);
        using var newKey = World.NewKey();
        response = await renewing.SendAsync(Programs.Post("simplereenroll", World.Request(newKey)), Cancellation);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, _programs.Authority.Submissions);
    }

    [Fact]
    public async Task Certificate_revoked_at_the_authority_cannot_renew()
    {
        // Revoked with the tools of the authority: the inventory of AegisEST does not know it.
        await _programs.Import(Programs.Inventory);
        var control = await _programs.StartControl();
        var address = await _programs.StartGateway();
        using var key = World.NewKey();
        using var client = _programs.Client(address);
        await client.SendAsync(
            Programs.Post("simpleenroll", World.Request(key), await _programs.Open()), Cancellation);
        var record = Assert.Single(await _programs.Read(s => s.ListActiveCertificates()));
        await control.DisposeAsync();

        await using var web = await CrlServer(_programs.Authority.Crl(1, record.Der));
        await _programs.StartControl($"{web.Urls.Single()}/ca.crl");
        using var identity = await _programs.Identity(key);
        using var renewing = _programs.Client(address, identity);
        using var newKey = World.NewKey();
        Assert.Equal(HttpStatusCode.Forbidden, await Programs.Renew(renewing, World.Request(newKey)));
        Assert.Equal(1, _programs.Authority.Submissions);
    }

    [Theory]
    [InlineData("ldap:///CN=ca")]
    [InlineData("ca.crl")]
    public void Unsupported_crl_address_stops_the_program(string address) => Assert.Throws<InvalidDataException>(() =>
        ControlHost.Build(new() { Database = _programs.Database, Channel = _programs.Channel, Crls = [address] }));

    [Theory]
    [InlineData("http://pki.example.com/ca.crl", "ldap:///CN=ca")]
    [InlineData("http://pki.example.com/ca.crl", "http://pki.example.com/ca.crl")]
    [InlineData(null, "http://pki.example.com/ca+.crl")]
    public void Delta_crl_needs_a_supported_address_and_a_complete_crl(string? complete, string delta) =>
        Assert.Throws<InvalidDataException>(() => ControlHost.Build(new()
        {
            Database = _programs.Database,
            Channel = _programs.Channel,
            Crls = complete is null ? [] : [complete],
            DeltaCrls = [delta],
        }));

    [Fact]
    public async Task Crl_reader_takes_only_what_is_at_the_address()
    {
        await using var web = await CrlServer([1, 2, 3]);
        using var reader = new CrlReader();
        var root = web.Urls.Single();
        Assert.Equal([1, 2, 3], await reader.ReadAsync($"{root}/ca.crl", Cancellation));
        await Assert.ThrowsAsync<HttpRequestException>(() => reader.ReadAsync($"{root}/missing", Cancellation));
        await Assert.ThrowsAsync<HttpRequestException>(() => reader.ReadAsync($"{root}/moved", Cancellation));
        await Assert.ThrowsAsync<HttpRequestException>(() => reader.ReadAsync($"{root}/large", Cancellation));
    }

    [Fact]
    public async Task Gateway_recovers_when_the_control_program_comes_back()
    {
        await _programs.Import(Programs.Inventory);
        var control = await _programs.StartControl();
        using var client = _programs.Client(await _programs.StartGateway());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("cacerts", Cancellation)).StatusCode);

        await control.StopAsync(Cancellation);
        await control.DisposeAsync();
        var response = await client.GetAsync("cacerts", Cancellation);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);

        await _programs.StartControl();

        // gRPC waits a little before it connects again.
        for (var attempt = 0; attempt < 50 && response.StatusCode != HttpStatusCode.OK; attempt++)
        {
            await Task.Delay(100, Cancellation);
            response = await client.GetAsync("cacerts", Cancellation);
        }

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Settings_of_the_web_server_cannot_add_a_listener()
    {
        const string Name = "Kestrel__Endpoints__Extra__Url";
        Environment.SetEnvironmentVariable(Name, "http://127.0.0.1:0");
        try
        {
            // Reads the only address of the gateway, and fails if there are two.
            Assert.Equal("https", (await _programs.StartGateway()).Scheme);
        }
        finally
        {
            Environment.SetEnvironmentVariable(Name, null);
        }
    }

    [Fact]
    public async Task Socket_is_closed_to_other_accounts_and_is_not_taken_over()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows uses a named pipe.");
        var control = await _programs.StartControl();
#pragma warning disable CA1416 // Skipped on Windows.
        var mode = File.GetUnixFileMode(_programs.Channel.Address);
#pragma warning restore CA1416
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite, mode);

        await Assert.ThrowsAsync<IOException>(() => _programs.StartControl());
        await control.StopAsync(Cancellation);
        await File.WriteAllTextAsync(_programs.Channel.Address, "a file given by mistake", Cancellation);
        await Assert.ThrowsAsync<IOException>(() => _programs.StartControl());
        Assert.True(File.Exists(_programs.Channel.Address));
    }

    [Fact]
    public async Task Pipe_admits_the_configured_account_and_the_gateway_checks_its_owner()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Only Windows has named pipes with an access list.");
        await _programs.Import(Programs.Inventory);
        _programs.Channel = _programs.Channel with { PeerAccount = $"{Environment.UserDomainName}\\{Environment.UserName}" };
        await _programs.StartControl();
        using var client = _programs.Client(await _programs.StartGateway());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("cacerts", Cancellation)).StatusCode);

        // Same pipe, but the gateway expects another account behind it.
        using var wary = _programs.Client(await _programs.StartGateway(
            _programs.Channel with { PeerAccount = "NT AUTHORITY\\LOCAL SERVICE" }));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await wary.GetAsync("cacerts", Cancellation)).StatusCode);
    }

    [Theory]
    [InlineData("""{ "database": "a.db" }""", "channel")]
    [InlineData("""{ "database": "a.db", "channel": { "address": "a" }, "chanel": 1 }""", "chanel")]
    [InlineData("""{ "database": null, "channel": { "address": "a" } }""", "database")]
    [InlineData("null", "empty")]
    [InlineData("{", "not valid")]
    public async Task Mistake_in_the_configuration_is_reported(string content, string expected)
    {
        var path = _programs.In("control.json");
        await File.WriteAllTextAsync(path, content, Cancellation);
        var error = Assert.Throws<InvalidDataException>(() => ConfigurationFile.Read<ControlOptions>(path));
        Assert.Contains(expected, error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("443")]
    [InlineData("192.0.2.1")]
    [InlineData("est.example.com:443")]
    public void Listening_address_must_be_complete(string listen)
    {
        var options = new GatewayOptions
        {
            Listen = listen,
            Certificate = new() { CertificateFile = _programs.In("server.pem"), KeyFile = _programs.In("server.key") },
            Authority = new() { Adcs = "server\\authority" },
            Channel = _programs.Channel,
        };
        Assert.Throws<InvalidDataException>(() => GatewayHost.Build(options, _programs.Authority));
    }

    [Fact]
    public void Server_certificate_must_come_from_one_place_with_its_key()
    {
        Assert.Throws<InvalidDataException>(() => new CertificateOptions().Load());
        Assert.Throws<InvalidDataException>(() =>
            new CertificateOptions { CertificateFile = _programs.In("server.pem") }.Load());
        Assert.Throws<InvalidDataException>(() => new CertificateOptions
        {
            CertificateFile = _programs.In("ca.pem"),
            KeyFile = _programs.In("server.key"),
        }.Load());
    }

    [Fact]
    public void Samples_are_valid()
    {
        var samples = Path.Combine(AppContext.BaseDirectory, "samples");
        ConfigurationFile.Read<ControlOptions>(Path.Combine(samples, "control.json"));
        ConfigurationFile.Read<GatewayOptions>(Path.Combine(samples, "gateway.json"));
        ConfigurationFile.Read<CrlPublisher.PublisherOptions>(Path.Combine(samples, "publisher.json"));
        Assert.NotEmpty(ConfigurationFile.Read<CLI.InventoryFile>(Path.Combine(samples, "inventory.json")).Devices);
    }

    private static async Task<WebApplication> CrlServer(byte[] crl)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var server = builder.Build();
        server.MapGet("/ca.crl", () => Results.Bytes(crl, "application/pkix-crl"));
        server.MapGet("/moved", () => Results.Redirect("/ca.crl"));
        server.MapGet("/large", () => Results.Bytes(new byte[CrlReader.MaximumSize + 1]));
        await server.StartAsync(Cancellation);
        return server;
    }
}

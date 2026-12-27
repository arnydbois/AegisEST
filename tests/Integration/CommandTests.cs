//===============================================================================================================
// Name        : CommandTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the local commands.
// Description : Imports, stop of the issuance, late renewals, mistakes and backup.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.CommandTests
//===============================================================================================================

using AegisEST.Inventory;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>Local commands, on a real database.</summary>
public sealed class CommandTests : IAsyncDisposable
{
    private readonly Programs _programs = new();

    public ValueTask DisposeAsync() => _programs.DisposeAsync();

    [Fact]
    public async Task Import_repeated_never_lifts_a_ban()
    {
        await _programs.Import(Programs.Inventory);
        var device = (await _programs.Read(s => s.FindDevice("sw-lab-01")))!;
        await _programs.Read(s =>
        {
            s.Save(device with { State = DeviceState.Banned });
            return true;
        });

        Assert.Equal(0, (await _programs.Import(Programs.Inventory)).Code);
        Assert.Equal(
            device with { State = DeviceState.Banned }, await _programs.Read(s => s.FindDevice("sw-lab-01")));
        Assert.Equal(1, (await Programs.Command("enroll", _programs.Database, "sw-lab-01", "web")).Code);
    }

    [Fact]
    public async Task Import_with_a_mistake_changes_nothing()
    {
        var (code, _, error) = await _programs.Import(new
        {
            devices = new[]
            {
                new { name = "sw-lab-01", profiles = new[] { new { profile = "missing", subjects = Array.Empty<string>() } } },
            },
        });
        Assert.Equal(1, code);
        Assert.Contains("missing", error, StringComparison.Ordinal);
        Assert.Null(await _programs.Read(s => s.FindDevice("sw-lab-01")));
    }

    [Fact]
    public async Task Import_refuses_authorities_without_their_root()
    {
        await File.WriteAllTextAsync(
            _programs.In("ca.pem"),
            System.Security.Cryptography.PemEncoding.WriteString("CERTIFICATE", _programs.Authority.Chain[0]),
            TestContext.Current.CancellationToken);
        var (code, _, error) = await _programs.Import(Programs.Inventory);
        Assert.Equal(1, code);
        Assert.Contains("root", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stop_reaches_the_devices_through_both_programs()
    {
        await _programs.Import(Programs.Inventory);
        await _programs.StartControl();
        using var client = _programs.Client(await _programs.StartGateway());
        using var key = World.NewKey();
        var code = await _programs.Open();
        Assert.Contains("not stopped", (await Programs.Command("issuance", _programs.Database)).Output, StringComparison.Ordinal);

        Assert.Equal(2, (await Programs.Command("issuance-stop", _programs.Database, " ")).Code);
        Assert.Equal(0, (await Programs.Command("issuance-stop", _programs.Database, "drill")).Code);
        Assert.Contains("STOPPED", (await Programs.Command("issuance", _programs.Database)).Output, StringComparison.Ordinal);
        var cancellation = TestContext.Current.CancellationToken;
        var response = await client.SendAsync(Programs.Post("simpleenroll", World.Request(key), code), cancellation);
        Assert.Equal(System.Net.HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);
        Assert.Equal(System.Net.HttpStatusCode.OK, (await client.GetAsync("cacerts", cancellation)).StatusCode);

        Assert.Equal(0, (await Programs.Command("issuance-resume", _programs.Database)).Code);
        response = await client.SendAsync(Programs.Post("simpleenroll", World.Request(key), code), cancellation);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Late_renewals_are_listed()
    {
        await _programs.Import(Programs.Inventory);
        Assert.Equal((0, "", ""), await Programs.Command("late", _programs.Database));

        // The lab authority gives a validity of 100 days, 90 of which are over.
        var now = DateTimeOffset.UtcNow;
        using var authority = new LabAuthority(new Clock { Now = now.AddDays(-90) }) { Validity = TimeSpan.FromDays(100) };
        using var key = World.NewKey();
        var der = authority.Issue(World.Request(key)).Certificate;
        await _programs.Read(s =>
        {
            s.Save(new CertificateRecord(
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(der)), der, s.FindDevice("sw-lab-01")!.Id, "web", "BB", now.AddDays(-90), now.AddDays(10),
                CertificateState.Active));
            return true;
        });
        var (code, output, _) = await Programs.Command("late", _programs.Database);
        Assert.Equal(0, code);
        Assert.StartsWith("sw-lab-01\tweb\texpires ", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_commands_fail_without_creating_a_database()
    {
        Assert.Equal(2, (await Programs.Command()).Code);
        Assert.Equal(2, (await Programs.Command("enroll", "a")).Code);
        Assert.Equal(1, (await Programs.Command("late", _programs.Database)).Code);
        Assert.False(File.Exists(_programs.Database));
        await _programs.Import(Programs.Inventory);
        Assert.Equal(1, (await Programs.Command("enroll", _programs.Database, "unknown", "web")).Code);
    }

    [Fact]
    public async Task Backup_is_a_usable_database()
    {
        await _programs.Import(Programs.Inventory);
        Assert.Equal(0, (await Programs.Command("backup", _programs.Database, _programs.In("copy.db"))).Code);
        Assert.Equal(0, (await Programs.Command("enroll", _programs.In("copy.db"), "sw-lab-01", "web")).Code);
    }

    [Fact]
    public async Task Restored_database_only_issues_after_the_records_were_read_or_with_an_explicit_choice()
    {
        await _programs.Import(Programs.Inventory);
        await Programs.Command("backup", _programs.Database, _programs.In("copy.db"));
        Assert.Contains("not stopped", (await Programs.Command("issuance", _programs.Database)).Output, StringComparison.Ordinal);
        await Check(_programs.In("copy.db"));

        // A copy made by another tool has no mark.
        Assert.Equal(0, (await Programs.Command("restored", _programs.Database)).Code);
        await Check(_programs.Database);

        static async Task Check(string database)
        {
            var output = (await Programs.Command("issuance", database)).Output;
            Assert.Contains("STOPPED", output, StringComparison.Ordinal);
            Assert.Contains("have not been read", output, StringComparison.Ordinal);
            var (code, _, error) = await Programs.Command("issuance-resume", database);
            Assert.Equal(1, code);
            Assert.Contains("--without-records", error, StringComparison.Ordinal);
            Assert.Equal(2, (await Programs.Command("issuance-resume", database, "--other")).Code);
            Assert.Equal(0, (await Programs.Command("issuance-resume", database, "--without-records")).Code);
            Assert.Contains("not stopped", (await Programs.Command("issuance", database)).Output, StringComparison.Ordinal);
        }
    }
}

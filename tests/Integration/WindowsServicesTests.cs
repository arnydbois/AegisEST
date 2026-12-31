//===============================================================================================================
// Name        : WindowsServicesTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the restart of the real Windows services.
// Description : Installs both programs as services on a disposable Windows server, then restarts them through the API.
//               Skipped everywhere else, because it uses the real names of the services.
// Usage       : AEGISEST_DISPOSABLE_SERVER=1 dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.WindowsServicesTests
//===============================================================================================================

using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>Both programs, installed as services on a server that is thrown away after the tests.</summary>
[Collection(Names)]
public sealed class WindowsServicesTests : IAsyncDisposable
{
    /// <summary>Tests that use the real names of the services, so one at a time.</summary>
    internal const string Names = "Names of the services";

    private const string Gateway = "AegisEST.Gateway";
    private const string Control = "AegisEST.Service";

    private static readonly string[] Administrator = ["administrator"];

    private readonly Programs _programs = new();

    [SupportedOSPlatformGuard("windows")]
    internal static bool IsDisposable =>
        OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("AEGISEST_DISPOSABLE_SERVER") == "1";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        if (IsDisposable)
        {
            foreach (var name in new[] { Gateway, Control })
            {
                // Without this, the recovery would start the program again.
                await Run("failure", name, "reset=", "0", "actions=", "");
                await Run("stop", name);
                await Run("delete", name);
            }

            // The files of a program are free a little after its stop.
            await Task.Delay(2000, CancellationToken.None);
        }

        await _programs.DisposeAsync();
    }

    [Fact]
    public async Task Both_services_are_restarted_through_the_api()
    {
        Assert.SkipUnless(IsDisposable, "Needs a disposable Windows server.");
        using var key = World.NewKey();
        var identity = _programs.Authority.Issue(World.Request(key, "CN=admin", "admin.example.com")).Certificate;
        using var client = Client(identity, key);
        await Install(identity);
        await Run("start", Gateway);
        await Run("start", Control);
        await Until(client, s => State(s, "gateway") == "running" && State(s, "control") == "running");

        // The control program cannot restart itself before Windows is told to start it again.
        var before = await Read(client);
        Assert.True(CanRestart(before, "gateway"));
        Assert.False(CanRestart(before, "control"));
        await Run("failure", Control, "reset=", "86400", "actions=", "restart/1000/restart/1000/restart/1000");
        Assert.True(CanRestart(await Read(client), "control"));

        var gateway = await Process(Gateway);
        Assert.Equal(HttpStatusCode.NoContent, (await Restart(client, "gateway")).StatusCode);
        Assert.NotEqual(gateway, await Process(Gateway));
        await Until(client, s => State(s, "gateway") == "running");

        // A gateway that is stopped can also be started.
        await Run("stop", Gateway);
        await Until(client, s => State(s, "gateway") == "stopped");
        Assert.Equal(HttpStatusCode.NoContent, (await Restart(client, "gateway")).StatusCode);
        await Until(client, s => State(s, "gateway") == "running");

        var control = await Process(Control);
        Assert.Equal(HttpStatusCode.NoContent, (await Restart(client, "control")).StatusCode);
        for (var attempt = 0; await Process(Control) is var current && (current == control || current == 0); attempt++)
        {
            Assert.True(attempt < 60, "Windows did not start the control program again.");
            await Task.Delay(500, Cancellation);
        }

        await Until(client, s => State(s, "control") == "running");
    }

    /// <summary>Writes the configurations, and creates the services with the local system account.</summary>
    private async Task Install(byte[] identity)
    {
        var certificate = new { certificateFile = _programs.In("server.pem"), keyFile = _programs.In("server.key") };
        var channel = new { address = _programs.Channel.Address };
        Write("gateway.json", new { listen = "127.0.0.1:18443", certificate, authority = new { adcs = @"unused\unused" }, channel });
        Write("control.json", new
        {
            database = _programs.Database,
            channel,
            administration = new
            {
                listen = "127.0.0.1:18444",
                certificate,
                clients = new[]
                {
                    new { name = "admin", fingerprint = "sha-256:" + Convert.ToHexString(SHA256.HashData(identity)), roles = Administrator },
                },
            },
        });
        await Create(Gateway, "gateway.json");
        await Create(Control, "control.json");

        void Write(string file, object content) => File.WriteAllText(_programs.In(file), JsonSerializer.Serialize(content));

        async Task Create(string name, string file) => Assert.Equal(0, (await Run(
            "create", name, "binPath=", $"\"{Path.Combine(AppContext.BaseDirectory, name + ".exe")}\" --config \"{_programs.In(file)}\"")).Code);
    }

    /// <summary>Creates a client of the API, known by its certificate.</summary>
    private HttpClient Client(byte[] certificate, ECDsa key)
    {
        using var loaded = X509CertificateLoader.LoadCertificate(certificate);
        using var joined = loaded.CopyWithPrivateKey(key);
        var client = _programs.Client(
            new("https://localhost:18444/api/v1/"),
            X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null));
        client.DefaultRequestHeaders.Add("AegisEST-Request", "test");
        return client;
    }

    private static Task<HttpResponseMessage> Restart(HttpClient client, string service) =>
        client.PostAsync(new Uri($"services/{service}/restart", UriKind.Relative), null, Cancellation);

    private static async Task<List<JsonElement>> Read(HttpClient client) =>
        [.. (await client.GetFromJsonAsync<JsonElement>("services", Cancellation)).EnumerateArray()];

    private static string? State(List<JsonElement> services, string id) => Find(services, id).GetProperty("state").GetString();

    private static bool CanRestart(List<JsonElement> services, string id) => Find(services, id).GetProperty("canRestart").GetBoolean();

    private static JsonElement Find(List<JsonElement> services, string id) =>
        services.Single(s => s.GetProperty("id").GetString() == id);

    /// <summary>Waits for a state. The API does not answer while its own program restarts.</summary>
    private static async Task Until(HttpClient client, Func<List<JsonElement>, bool> expected)
    {
        var last = "no answer";
        for (var attempt = 0; attempt < 60; attempt++)
        {
            try
            {
                var services = await Read(client);
                if (expected(services))
                {
                    return;
                }

                last = string.Join(' ', services);
            }
            catch (HttpRequestException e)
            {
                last = e.Message;
            }

            await Task.Delay(500, Cancellation);
        }

        Assert.Fail(last);
    }

    /// <summary>Number of the process of a service, or 0 when it is stopped.</summary>
    private static async Task<int> Process(string name) => int.Parse(
        (await Run("queryex", name)).Output.Split('\n').Single(l => l.Contains("PID", StringComparison.Ordinal)).Split(':')[1],
        System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Runs the command of Windows that manages the services.</summary>
    private static async Task<(int Code, string Output)> Run(params string[] arguments)
    {
        using var process = System.Diagnostics.Process.Start(new ProcessStartInfo("sc.exe", arguments) { RedirectStandardOutput = true })!;
        var output = await process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        await process.WaitForExitAsync(CancellationToken.None);
        return (process.ExitCode, output);
    }
}

//===============================================================================================================
// Name        : TestServerTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the test server, as another project uses it.
// Description : Starts the program, writes its commands, reads its answers, and sends EST requests to it.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.TestServerTests
//===============================================================================================================

using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AegisEST.Protocol;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>The program that the tests of a client start.</summary>
public sealed class TestServerTests : IDisposable
{
    private const string Name = "srv-lab-01.example.com";

    private readonly DirectoryInfo _parent = Directory.CreateTempSubdirectory("aegisest-");
    private readonly ECDsa _key = World.NewKey();
    private Process? _process;
    private Uri? _address;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string Folder => Path.Combine(_parent.FullName, "server");

    public void Dispose()
    {
        if (_process is { } process)
        {
            // Closing the input is how a test stops the server.
            process.StandardInput.Close();
            if (!process.WaitForExit(TimeSpan.FromSeconds(30)))
            {
                process.Kill();
                process.WaitForExit();
            }

            process.Dispose();
        }

        _key.Dispose();
        _parent.Delete(recursive: true);
    }

    [Fact]
    public async Task Client_enrolls_renews_and_is_banned()
    {
        await StartAsync();
        using var client = Client();
        var first = await EnrollAsync(client);
        using var identity = Join(first);
        using var renewing = Client(identity);
        using var newKey = World.NewKey();
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(renewing, "simplereenroll", newKey)).Status);

        Assert.Equal(0, (await RunAsync("ban srv-lab-01 lost in a move")).Code);
        Assert.Contains("lost in a move", (await RunAsync("status srv-lab-01")).Output, StringComparison.Ordinal);
        using var thirdKey = World.NewKey();
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(renewing, "simplereenroll", thirdKey)).Status);
    }

    [Fact]
    public async Task Authority_answers_as_asked()
    {
        await StartAsync("--retry", "2");
        using var client = Client();
        var code = await OpenAsync();

        await AnswerAsync("unavailable");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await SendAsync(client, "simpleenroll", _key, code)).Status);
        await AnswerAsync("pending");
        var pending = await SendAsync(client, "simpleenroll", _key, code);
        Assert.Equal((HttpStatusCode.Accepted, TimeSpan.FromSeconds(2)), (pending.Status, pending.RetryAfter));

        // The same request, which the authority held, then gives the certificate.
        await AnswerAsync("issue");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(client, "simpleenroll", _key, code)).Status);

        using var other = World.NewKey();
        await AnswerAsync("withhold");
        Assert.Equal(
            HttpStatusCode.InternalServerError, (await SendAsync(client, "simpleenroll", other, await OpenAsync())).Status);
        await AnswerAsync("deny");
        Assert.Equal(HttpStatusCode.BadGateway, (await SendAsync(client, "simpleenroll", other, await OpenAsync())).Status);
    }

    [Fact]
    public async Task Lost_answer_is_given_again_until_the_end_of_the_window()
    {
        await StartAsync("--repeat-window", "8");
        using var client = Client();
        using var identity = Join(await EnrollAsync(client));
        using var renewing = Client(identity);
        using var newKey = World.NewKey();

        // The client stops waiting once the authority has the request: the certificate is issued all the same.
        Assert.Equal(0, (await RunAsync("delay 3")).Code);
        using (var stop = CancellationTokenSource.CreateLinkedTokenSource(Cancellation))
        {
            var lost = SendAsync(renewing, "simplereenroll", newKey, cancellation: stop.Token);
            await WaitForAsync("requests", "2");
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lost);
        }

        await WaitForAsync("status srv-lab-01", "replaced");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(renewing, "simplereenroll", newKey)).Status);
        await Task.Delay(TimeSpan.FromSeconds(8), Cancellation);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(renewing, "simplereenroll", newKey)).Status);
    }

    [Fact]
    public async Task Certificate_can_expire_during_a_test()
    {
        await StartAsync();
        Assert.Equal(0, (await RunAsync("validity 60")).Code);
        using var client = Client();
        using var certificate = X509CertificateLoader.LoadCertificate(await EnrollAsync(client));
        Assert.Equal(TimeSpan.FromSeconds(60), certificate.NotAfter - certificate.NotBefore);
    }

    [Fact]
    public async Task Unknown_command_is_refused_and_the_server_continues()
    {
        await StartAsync();
        foreach (var command in new[] { "answer maybe", "answer 7", "delay -1", "validity 0", "requests 1", "nothing", "" })
        {
            Assert.Equal((command, 2), (command, (await RunAsync(command)).Code));
        }

        Assert.Equal(0, (await RunAsync("status srv-lab-01")).Code);
    }

    [Fact]
    public async Task Existing_folder_is_never_used()
    {
        Directory.CreateDirectory(Folder);
        using var process = Launch();
        await process.WaitForExitAsync(Cancellation);
        Assert.Equal(1, process.ExitCode);
        Assert.Contains("already exists", await process.StandardError.ReadToEndAsync(Cancellation), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Folder));
    }

    /// <summary>Launches the program.</summary>
    private Process Launch(params string[] options) => Process.Start(
        new ProcessStartInfo(
            Path.Combine(AppContext.BaseDirectory, "AegisEST.TestServer" + (OperatingSystem.IsWindows() ? ".exe" : "")),
            [Folder, .. options])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;

    /// <summary>Starts the server and waits until it answers.</summary>
    private async Task StartAsync(params string[] options)
    {
        _process = Launch(options);

        // Read all the time: a full pipe would block the server.
        var log = new StringBuilder();
        _process.ErrorDataReceived += (_, line) => { lock (log) { log.AppendLine(line.Data); } };
        _process.BeginErrorReadLine();
        var ready = await _process.StandardOutput.ReadLineAsync(Cancellation);
        Assert.True(ready is not null, log.ToString());
        var server = JsonDocument.Parse(ready).RootElement;
        Assert.Equal(Name, server.GetProperty("name").GetString());
        Assert.Equal(Path.Combine(Folder, "root.pem"), server.GetProperty("root").GetString());
        _address = new($"{server.GetProperty("url").GetString()}/.well-known/est/{server.GetProperty("label").GetString()}/");
    }

    /// <summary>Runs a command, and reads its answer up to the line that gives its result.</summary>
    private async Task<(int Code, string Output)> RunAsync(string command)
    {
        await _process!.StandardInput.WriteLineAsync(command.AsMemory(), Cancellation);
        await _process.StandardInput.FlushAsync(Cancellation);
        var output = new StringBuilder();
        while (await _process.StandardOutput.ReadLineAsync(Cancellation) is { } line)
        {
            if (line.StartsWith("= ", StringComparison.Ordinal))
            {
                return (line[2] - '0', output.ToString());
            }

            output.AppendLine(line);
        }

        throw new InvalidOperationException("The server stopped.");
    }

    private async Task AnswerAsync(string answer) => Assert.Equal(0, (await RunAsync($"answer {answer}")).Code);

    /// <summary>Repeats a command until its answer contains a text.</summary>
    private async Task WaitForAsync(string command, string text)
    {
        for (var attempt = 0; !(await RunAsync(command)).Output.Contains(text, StringComparison.Ordinal); attempt++)
        {
            Assert.True(attempt < 100);
            await Task.Delay(100, Cancellation);
        }
    }

    /// <summary>Opens enrollment and reads the code.</summary>
    private async Task<string> OpenAsync()
    {
        var (code, output) = await RunAsync("enroll srv-lab-01 servers");
        Assert.Equal(0, code);
        return output.Split('\n').Single(l => l.StartsWith("Code:", StringComparison.Ordinal))["Code:".Length..].Trim();
    }

    /// <summary>Obtains the first certificate.</summary>
    private async Task<byte[]> EnrollAsync(HttpClient client)
    {
        var (status, _, body) = await SendAsync(client, "simpleenroll", _key, await OpenAsync());
        Assert.Equal(HttpStatusCode.OK, status);
        var message = new SignedCms();
        message.Decode(Convert.FromBase64String(body));
        return Assert.Single(message.Certificates).RawData;
    }

    /// <summary>Sends an EST request.</summary>
    private static async Task<(HttpStatusCode Status, TimeSpan? RetryAfter, string Body)> SendAsync(
        HttpClient client, string operation, ECDsa key, string? code = null, CancellationToken? cancellation = null)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, operation)
        {
            Content = new ByteArrayContent(EstBase64.Encode(World.Request(key, $"CN={Name}", Name))),
        };
        message.Content.Headers.ContentType = new(EstMediaTypes.Pkcs10);
        message.Headers.Authorization = code is null ? null : new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"srv-lab-01:{code}")));
        using var response = await client.SendAsync(message, cancellation ?? Cancellation);
        return (response.StatusCode, response.Headers.RetryAfter?.Delta,
            await response.Content.ReadAsStringAsync(Cancellation));
    }

    /// <summary>Joins a certificate and the first key.</summary>
    private X509Certificate2 Join(byte[] der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        using var joined = certificate.CopyWithPrivateKey(_key);
        return X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Creates a client that only trusts the root written by the server.</summary>
    private HttpClient Client(X509Certificate2? identity = null)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.ImportFromPemFile(Path.Combine(Folder, "root.pem"));
        return new(new SocketsHttpHandler
        {
            SslOptions = new()
            {
                ClientCertificates = identity is null ? null : [identity],
                CertificateChainPolicy = policy,
            },
        })
        { BaseAddress = _address };
    }
}

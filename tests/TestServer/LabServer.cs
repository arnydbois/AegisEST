//===============================================================================================================
// Name        : LabServer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : The two programs of AegisEST, with a simulated authority.
// Description : - Writes the certificates, the configuration and a first device in a new folder.
//               - Starts the real control program and the real gateway, on this computer only.
//               - Runs the commands that change the authority, and passes the others to the program "aegisest".
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AegisEST.CLI;
using AegisEST.Channel;
using AegisEST.Enrollment;
using AegisEST.Gateway;
using AegisEST.Service;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace AegisEST.TestServer;

/// <summary>A disposable AegisEST server. Its keys and its database last as long as its folder.</summary>
internal sealed class LabServer : IAsyncDisposable
{
    /// <summary>First device, and its profile.</summary>
    private const string Device = "srv-lab-01";
    private const string Profile = "servers";

    private readonly string _folder;
    private readonly SimulatedAuthority _authority;
    private WebApplication? _control;
    private WebApplication? _gateway;

    private LabServer(string folder)
    {
        _folder = folder;
        _authority = new(In("ca.crl"));
    }

    private string Database => In("aegisest.db");

    /// <summary>Prepares the folder and starts both programs.</summary>
    /// <param name="folder">Folder to create. An existing one is refused, so that nothing is ever replaced.</param>
    /// <param name="port">Port, or 0 for any free one.</param>
    /// <param name="settings">Durations and limits, often shorter than the real ones.</param>
    public static async Task<LabServer> StartAsync(string folder, int port, EnrollmentSettings settings)
    {
        folder = Path.GetFullPath(folder);
        if (Path.Exists(folder))
        {
            throw new IOException($"{folder} already exists.");
        }

        Directory.CreateDirectory(folder);
        var server = new LabServer(folder);
        try
        {
            await server.StartAsync(port, settings).ConfigureAwait(false);
            return server;
        }
        catch
        {
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>What a client needs to enroll, in one line of JSON. The command "enroll" gives the code.</summary>
    public string Describe() => JsonSerializer.Serialize(new
    {
        url = $"https://localhost:{new Uri(_gateway!.Urls.Single()).Port}",
        label = Profile,
        root = In("root.pem"),
        device = Device,
        profile = Profile,
        name = $"{Device}.example.com",
    });

    /// <summary>Runs one command. The result is 0 if it succeeded, as for the program "aegisest".</summary>
    public async Task<int> RunAsync(string line, TextWriter output)
    {
        // Only the last argument can contain spaces: the path of a file, or the reason of a ban.
        var name = line.Split(' ')[0];
        var words = line.Split(
            ' ', name is "import" or "audit-export" or "backup" or "issuance-stop" ? 2 : 3,
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        switch (words)
        {
            case ["answer", var text] when Enum.TryParse<Answer>(text, ignoreCase: true, out var answer)
                && Enum.IsDefined(answer):
                _authority.Answer = answer;
                return 0;
            case ["delay", var text] when TryReadSeconds(text, out var delay):
                _authority.Delay = delay;
                return 0;
            case ["validity", var text] when TryReadSeconds(text, out var validity) && validity > TimeSpan.Zero:
                _authority.Validity = validity;
                return 0;
            case ["requests"]:
                await output.WriteLineAsync(_authority.Requests.ToString(CultureInfo.InvariantCulture))
                    .ConfigureAwait(false);
                return 0;
            case ["answer" or "delay" or "validity" or "requests", ..] or []:
                await output.WriteLineAsync(
                    "answer issue|pending|deny|unavailable|withhold, delay <seconds>, validity <seconds>, requests, or a "
                    + "command of aegisest without its database.").ConfigureAwait(false);
                return 2;
            default:
                return await Commands.RunAsync([words[0], Database, .. words[1..]], output, output)
                    .ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        // The gateway first: it asks its questions to the control program.
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync().ConfigureAwait(false);
        }

        if (_control is not null)
        {
            await _control.DisposeAsync().ConfigureAwait(false);
        }

        _authority.Dispose();
    }

    /// <summary>Reads a whole number of seconds.</summary>
    private static bool TryReadSeconds(string text, out TimeSpan time)
    {
        var valid = int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds);
        time = TimeSpan.FromSeconds(seconds);
        return valid;
    }

    /// <summary>Writes the files, then starts the programs.</summary>
    private async Task StartAsync(int port, EnrollmentSettings settings)
    {
        using var certificate = WriteCertificates();
        _authority.Publish();
        await ImportAsync().ConfigureAwait(false);

        var channel = new ChannelOptions
        {
            Address = OperatingSystem.IsWindows() ? $"aegisest-test-{Guid.NewGuid()}" : In("control.sock"),
        };
        _control = ControlHost.Build(
            new() { Database = Database, Channel = channel, Crls = [In("ca.crl")] }, _authority, settings: settings);
        await _control.StartAsync().ConfigureAwait(false);
        _gateway = GatewayHost.Build(
            new()
            {
                // Never reachable from another computer: anyone who reads the codes here could enroll.
                Listen = $"127.0.0.1:{port}",
                Certificate = new() { CertificateFile = In("server.pem"), KeyFile = In("server.key") },
                Authority = new() { Adcs = "unused\\unused" },
                Channel = channel,
            },
            _authority);
        await _gateway.StartAsync().ConfigureAwait(false);

        // Until the CRL is read, every renewal would receive 503.
        var revocation = _control.Services.GetRequiredService<IRevocationStatus>();
        for (var attempt = 0; revocation.Check(certificate) != RevocationAnswer.Good; attempt++)
        {
            if (attempt == 300)
            {
                throw new IOException("The control program did not read the CRL.");
            }

            await Task.Delay(100).ConfigureAwait(false);
        }
    }

    /// <summary>Creates the certificate of the gateway, and writes it with the authorities.</summary>
    private X509Certificate2 WriteCertificates()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        var issued = _authority.Issue(request.CreateSigningRequest()).Certificate;

        File.WriteAllText(In("server.key"), key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(In("server.pem"), Pem(issued, _authority.Chain[0]));
        File.WriteAllText(In("ca.pem"), Pem([.. _authority.Chain]));
        File.WriteAllText(In("root.pem"), Pem(_authority.Chain[^1]));
        return X509CertificateLoader.LoadCertificate(issued);
    }

    /// <summary>Adds the first device. The file is an example for the ones that a test adds with "import".</summary>
    private async Task ImportAsync()
    {
        string[] authorities = ["ca.pem"];
        string[] labels = [Profile];
        string[] subjects = [$"CN={Device}.example.com"];
        string[] names = [$"{Device}.example.com"];
        await File.WriteAllTextAsync(In("inventory.json"), JsonSerializer.Serialize(new
        {
            profiles = new[] { new { name = Profile, authorityProfile = "Simulated", authorityFiles = authorities, labels } },
            devices = new[] { new { name = Device, profiles = new[] { new { profile = Profile, subjects, dnsNames = names } } } },
        })).ConfigureAwait(false);
        using var messages = new StringWriter();
        if (await Commands.RunAsync(["import", Database, In("inventory.json")], messages, messages)
            .ConfigureAwait(false) != 0)
        {
            throw new InvalidDataException(messages.ToString());
        }
    }

    /// <summary>Writes certificates in PEM.</summary>
    private static string Pem(params byte[][] certificates) =>
        string.Join('\n', certificates.Select(c => PemEncoding.WriteString("CERTIFICATE", c)));

    /// <summary>Path of a file of this server.</summary>
    private string In(string name) => Path.Combine(_folder, name);
}

//===============================================================================================================
// Name        : LoadTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Measures the programs with many devices at once.
// Description : Every device enrolls, then renews, each from its own address. The authority of the test takes 100 ms
//               for each certificate, as a real one could. These tests are slow: they only run on request.
// Usage       : AEGISEST_LOAD=1000 dotnet run --project tests/Integration -c Release -- -explicit only
//                   -class AegisEST.Tests.Integration.LoadTests -showliveoutput
//===============================================================================================================

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Storage;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Integration;

/// <summary>Many devices at once, as after a long outage.</summary>
public sealed class LoadTests : IAsyncDisposable
{
    private readonly Programs _programs = new();

    /// <summary>Number of devices.</summary>
    private static int Count { get; } =
        int.Parse(Environment.GetEnvironmentVariable("AEGISEST_LOAD") ?? "200", CultureInfo.InvariantCulture);

    public ValueTask DisposeAsync() => _programs.DisposeAsync();

    [Theory(Explicit = true)]
    [InlineData(20)]
    [InlineData(200)]
    [InlineData(400)]
    public async Task Every_device_enrolls_then_renews(int atOnce)
    {
        _programs.Issuer = new SlowAuthority(_programs.Authority);
        var devices = await PrepareAsync();
        await File.WriteAllBytesAsync(_programs.In("lab.crl"), _programs.Authority.Crl(1), TestContext.Current.CancellationToken);
        await _programs.StartControl(_programs.In("lab.crl"));
        var address = await _programs.StartGateway();

        await MeasureAsync("Enrollment", devices, atOnce, async device =>
        {
            using var client = _programs.Client(address, source: device.Address);
            var request = Programs.Post("simpleenroll", device.Request);
            request.Headers.Authorization = new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{device.Name}:{device.Code}")));
            return (await client.SendAsync(request, TestContext.Current.CancellationToken)).StatusCode;
        });

        var issued = (await _programs.Read(s => s.ListActiveCertificates())).ToDictionary(c => c.DeviceId);
        await MeasureAsync("Renewal", devices, atOnce, async device =>
        {
            using var certificate = X509CertificateLoader.LoadCertificate(issued[device.Id].Der);
            using var joined = certificate.CopyWithPrivateKey(device.Key);
            using var identity = X509CertificateLoader.LoadPkcs12(joined.Export(X509ContentType.Pfx), null);
            using var client = _programs.Client(address, identity, source: device.Address);
            return (await client.SendAsync(Programs.Post("simplereenroll", device.Renewal), TestContext.Current.CancellationToken)).StatusCode;
        });
    }

    /// <summary>Runs an operation for each device, and writes how long it took.</summary>
    private static async Task MeasureAsync(string name, List<LabDevice> devices, int atOnce, Func<LabDevice, Task<HttpStatusCode>> operation)
    {
        var results = new ConcurrentBag<(string Result, double Seconds)>();
        var total = Stopwatch.StartNew();
        await Parallel.ForEachAsync(
            devices, new ParallelOptions { MaxDegreeOfParallelism = atOnce, CancellationToken = TestContext.Current.CancellationToken },
            async (device, _) =>
            {
                var time = Stopwatch.StartNew();
                string result;
                try
                {
                    result = (await operation(device)).ToString();
                }
                catch (HttpRequestException e)
                {
                    result = e.GetBaseException().Message;
                }

                results.Add((result, time.Elapsed.TotalSeconds));
            });
        var times = results.Select(r => r.Seconds).Order().ToList();
        var answers = string.Join(", ", results.CountBy(r => r.Result).Select(r => $"{r.Key}: {r.Value}"));
        TestContext.Current.TestOutputHelper!.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"{name}, {devices.Count} devices, {atOnce} at once: {devices.Count / total.Elapsed.TotalSeconds:F0} each second; "
            + $"median {times[times.Count / 2]:F2} s, 95 % under {times[times.Count * 95 / 100]:F2} s, longest {times[^1]:F2} s; "
            + $"{answers}"));
        Assert.All(results, r => Assert.Equal(nameof(HttpStatusCode.OK), r.Result));
    }

    /// <summary>Imports the devices, opens their enrollment and prepares their requests.</summary>
    private async Task<List<LabDevice>> PrepareAsync()
    {
        var names = Enumerable.Range(0, Count).Select(i => $"sw-{i:D5}").ToList();
        string[] authorities = ["ca.pem"];
        var (code, _, error) = await _programs.Import(new
        {
            profiles = new[] { new { name = "web", authorityProfile = "LabWeb", authorityFiles = authorities, @default = true } },
            devices = names.Select(n => new
            {
                name = n,
                profiles = new[] { new { profile = "web", subjects = new[] { $"CN={n}.example.com" }, dnsNames = new[] { $"{n}.example.com" } } },
            }),
        });
        Assert.True(code == 0, error);
        return await _programs.Read(s => names.Select((name, i) =>
        {
            var id = s.FindDevice(name)!.Id;
            var (opened, text) = EnrollmentCode.Create(id, "web", DateTimeOffset.UtcNow.AddHours(1));
            s.Save(opened);
            var (key, next) = (World.NewKey(), World.NewKey());
            return new LabDevice(
                id, name, text, new IPAddress([127, 1, (byte)(i >> 8), (byte)i]), key,
                World.Request(key, $"CN={name}.example.com", $"{name}.example.com"),
                World.Request(next, $"CN={name}.example.com", $"{name}.example.com"));
        }).ToList());
    }

    /// <summary>A device of the test, with what it will send.</summary>
    private sealed record LabDevice(
        Guid Id, string Name, string Code, IPAddress Address, ECDsa Key, byte[] Request, byte[] Renewal);

    /// <summary>Takes a time to answer.</summary>
    private sealed class SlowAuthority(LabAuthority authority) : ICertificateIssuer
    {
        public async Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken)
        {
            await Task.Delay(100, cancellationToken);
            return authority.Issue(request.Request);
        }

        public Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
            authority.RetrieveAsync(id, cancellationToken);
    }
}

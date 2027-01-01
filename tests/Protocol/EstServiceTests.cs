//===============================================================================================================
// Name        : EstServiceTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the EST service.
// Description : Follows docs/architecture/est-conformance.md, whose numbers begin the names of the tests (E01,
//               T08 for the lines E-01, T-08 and so on).
// Usage       : dotnet run --project tests/Protocol -- -class AegisEST.Tests.Protocol.EstServiceTests
//===============================================================================================================

using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Gateway;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Security;
using AegisEST.Tests.Unit;

namespace AegisEST.Tests.Protocol;

/// <summary>EST over real HTTPS connections. The numbers in the names are those of the conformance matrix.</summary>
public sealed class EstServiceTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<SslProtocols> Versions => [SslProtocols.Tls12, SslProtocols.Tls13];

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Theory, MemberData(nameof(Versions))]
    [Trait("Requirement", "E-01"), Trait("Requirement", "E-02"), Trait("Requirement", "E-08"), Trait("Requirement", "T-05")]
    public async Task E01_device_enrolls_with_a_code_then_renews_with_its_certificate(SslProtocols protocol)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client(protocol);
        var code = await _world.Open();

        var response = await client.SendAsync(EstServer.Post("simpleenroll", World.Request(_key), code), Cancellation);
        Assert.Equal(EstMediaTypes.CertsOnly, response.Content.Headers.ContentType!.ToString());
        var certificate = Assert.Single(await EstServer.ReadCertificates(response));

        using var identity = EstServer.WithKey(certificate, _key);
        using var renewing = server.Client(protocol, identity);
        using var newKey = World.NewKey();
        response = await renewing.SendAsync(EstServer.Post("simplereenroll", World.Request(newKey)), Cancellation);
        var renewed = Assert.Single(await EstServer.ReadCertificates(response));
        Assert.Equal(CertificateState.Active, _world.Record(renewed).State);
        Assert.Equal(CertificateState.Replaced, _world.Record(certificate).State);
        Assert.DoesNotContain(code, server.Log.Text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Basic ", server.Log.Text, StringComparison.Ordinal);
    }

    [Fact, Trait("Requirement", "E-02")]
    public async Task E02_missing_credentials_are_asked_for()
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var response = await client.SendAsync(EstServer.Post("simpleenroll", World.Request(_key)), Cancellation);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Basic", Assert.Single(response.Headers.WwwAuthenticate).Scheme);

        // A code never renews, so none is asked for.
        response = await client.SendAsync(EstServer.Post("simplereenroll", World.Request(_key), "code"), Cancellation);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
    }

    [Theory]
    [InlineData("Basic !!!")]
    [InlineData("Basic bm9jb2xvbg==")]
    [InlineData("Bearer abc")]
    public async Task Unusable_credentials_count_as_missing(string header)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var message = EstServer.Post("simpleenroll", World.Request(_key));
        message.Headers.TryAddWithoutValidation("Authorization", header);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(message, Cancellation)).StatusCode);
    }

    [Fact]
    public async Task Certificate_that_is_not_known_does_not_break_the_connection()
    {
        await using var server = await EstServer.Start(_world);
        var self = new CertificateRequest("CN=unknown", _key, HashAlgorithmName.SHA384);
        using var unknown = self.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(-1));
        using var identity = EstServer.WithKey(unknown.RawData, _key);
        using var client = server.Client(certificate: identity);

        // Expired and self-signed: refused for a renewal, but a code still works.
        var response = await client.SendAsync(EstServer.Post("simplereenroll", World.Request(_key)), Cancellation);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        response = await client.SendAsync(
            EstServer.Post("simpleenroll", World.Request(_key), await _world.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory, MemberData(nameof(Versions))]
    [Trait("Requirement", "C-01"), Trait("Requirement", "C-02"), Trait("Requirement", "C-03")]
    [Trait("Requirement", "C-04"), Trait("Requirement", "C-05")]
    public async Task C01_authority_certificates_need_no_authentication(SslProtocols protocol)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client(protocol);
        var response = await client.GetAsync("cacerts", Cancellation);
        Assert.Equal("application/pkcs7-mime", response.Content.Headers.ContentType!.ToString());
        var certificates = await EstServer.ReadCertificates(response);
        Assert.Equal(_world.Authority.Chain.Select(Convert.ToHexString).Order(), certificates.Select(Convert.ToHexString).Order());
    }

    [Fact]
    [Trait("Requirement", "A-01"), Trait("Requirement", "A-02"), Trait("Requirement", "A-04"), Trait("Requirement", "P-03")]
    public async Task A01_attributes_announce_the_curve_and_the_required_channel_binding()
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var response = await client.GetAsync("csrattrs", Cancellation);
        Assert.Equal("application/csrattrs", response.Content.Headers.ContentType!.ToString());
        var before = await Read(response);
        Assert.Contains(Oids.Secp384r1, before);
        Assert.Contains(Oids.EcdsaWithSha384, before);
        Assert.DoesNotContain(Oids.ChallengePassword, before);

        _world.Set((CertificateProfile p) => p with { ChannelBindingRequired = true });
        Assert.Contains(Oids.ChallengePassword, await Read(await client.GetAsync("csrattrs", Cancellation)));

        static async Task<List<string>> Read(HttpResponseMessage response)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var der = Convert.FromBase64String(await response.Content.ReadAsStringAsync());
            var items = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            var oids = new List<string>();
            while (items.HasData)
            {
                if (items.PeekTag() == Asn1Tag.ObjectIdentifier)
                {
                    oids.Add(items.ReadObjectIdentifier());
                    continue;
                }

                var attribute = items.ReadSequence();
                oids.Add(attribute.ReadObjectIdentifier());
                oids.Add(attribute.ReadSetOf().ReadObjectIdentifier());
            }

            return oids;
        }
    }

    [Theory]
    [Trait("Requirement", "T-08"), Trait("Requirement", "T-09"), Trait("Requirement", "O-01"), Trait("Requirement", "O-02")]
    [InlineData("GET", "cacerts", 200)]
    [InlineData("GET", "web/cacerts", 200)]
    [InlineData("GET", "unknown/cacerts", 404)]
    [InlineData("GET", "unknown", 404)]
    [InlineData("GET", "../../", 404)]
    [InlineData("POST", "cacerts", 405)]
    [InlineData("GET", "simpleenroll", 405)]
    [InlineData("POST", "fullcmc", 501)]
    [InlineData("POST", "serverkeygen", 501)]
    public async Task T08_paths_and_methods(string method, string path, int status)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        using var message = new HttpRequestMessage(new(method), path);
        var response = await client.SendAsync(message, Cancellation);
        Assert.Equal(status, (int)response.StatusCode);
        if (status == 405)
        {
            Assert.NotEmpty(response.Content.Headers.Allow);
        }
    }

    [Fact, Trait("Requirement", "T-13"), Trait("Requirement", "T-14")]
    public async Task T13_transfer_encoding_header_is_ignored_and_line_breaks_are_accepted()
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var message = EstServer.Post("simpleenroll", World.Request(_key), await _world.Open());
        message.Content = new StringContent(
            Convert.ToBase64String(World.Request(_key), Base64FormattingOptions.InsertLineBreaks) + "\r\n");
        message.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("Application/PKCS10; x=y");
        message.Content.Headers.Add("Content-Transfer-Encoding", "binary");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(message, Cancellation)).StatusCode);
    }

    [Theory]
    [Trait("Requirement", "E-09"), Trait("Requirement", "E-10")]
    [InlineData("application/pkcs10", "not base64!", 400)]
    [InlineData("application/pkcs10", "AAAA", 400)]
    [InlineData("application/pkcs10", "", 400)]
    [InlineData("text/plain", "AAAA", 415)]
    [InlineData(null, "AAAA", 415)]
    public async Task E09_bad_bodies_get_a_readable_error(string? type, string body, int status)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var message = EstServer.Post("simpleenroll", [], await _world.Open());
        message.Content = new ByteArrayContent(Encoding.ASCII.GetBytes(body));
        message.Content.Headers.ContentType = type is null ? null : new(type);
        var response = await client.SendAsync(message, Cancellation);
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal("text/plain", response.Content.Headers.ContentType!.MediaType);
        Assert.NotEmpty(await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Large_body_is_refused(bool knownLength)
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();

        // Just over the limit in base64, and sent only once the server agrees. Otherwise the server could close the
        // connection while the client is still writing, and the client would not see the answer.
        var message = EstServer.Post("simpleenroll", new byte[25_000], await _world.Open());
        message.Headers.ExpectContinue = true;
        message.Headers.TransferEncodingChunked = !knownLength;
        Assert.Equal(
            HttpStatusCode.RequestEntityTooLarge, (await client.SendAsync(message, Cancellation)).StatusCode);
    }

    [Fact, Trait("Requirement", "E-11"), Trait("Requirement", "E-12"), Trait("Requirement", "E-13")]
    public async Task E11_pending_request_gets_202_then_the_certificate()
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        var code = await _world.Open();
        var request = World.Request(_key);
        _world.Authority.Answer = new AuthorityOutcome.Pending(new("42"));
        for (var i = 0; i < 2; i++)
        {
            var response = await client.SendAsync(EstServer.Post("simpleenroll", World.Request(_key), code), Cancellation);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            Assert.Equal(TimeSpan.FromMinutes(5), response.Headers.RetryAfter!.Delta);
        }

        _world.Authority.Held = request;
        var final = await client.SendAsync(EstServer.Post("simpleenroll", World.Request(_key), code), Cancellation);
        Assert.Single(await EstServer.ReadCertificates(final));
        Assert.Equal(1, _world.Authority.Submissions);
    }

    [Fact]
    public async Task Failure_of_the_authority_is_not_a_refusal_and_reveals_nothing()
    {
        await using var server = await EstServer.Start(_world, issuer: new BrokenIssuer());
        using var client = server.Client();
        var response = await client.SendAsync(
            EstServer.Post("simpleenroll", World.Request(_key), await _world.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(EnrollmentState.Unknown, Assert.Single(_world.Store.Current.Enrollments.Values).State);
        Assert.DoesNotContain("internal", await response.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refusal_of_the_authority_does_not_look_like_a_refused_device()
    {
        await using var server = await EstServer.Start(_world);
        using var client = server.Client();
        _world.Authority.Answer = new AuthorityOutcome.Denied("internal rule");
        var response = await client.SendAsync(
            EstServer.Post("simpleenroll", World.Request(_key), await _world.Open()), Cancellation);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain("internal", await response.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_the_control_process_nothing_is_submitted()
    {
        await using var server = await EstServer.Start(_world, decisions: new BrokenDecisions());
        using var client = server.Client();
        foreach (var message in new[]
        {
            EstServer.Post("simpleenroll", World.Request(_key), "code"), new HttpRequestMessage(HttpMethod.Get, "cacerts"),
        })
        {
            var response = await client.SendAsync(message, Cancellation);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            Assert.NotNull(response.Headers.RetryAfter);
            Assert.DoesNotContain("internal", await response.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
        }

        Assert.Equal(0, _world.Authority.Submissions);
    }

    [Fact]
    public async Task Client_that_disconnects_does_not_leave_a_request_without_a_result()
    {
        var issuer = new SlowIssuer(_world.Authority);
        await using var server = await EstServer.Start(_world, issuer: issuer);
        using var client = server.Client();
        using var stop = new CancellationTokenSource();
        var sending = client.SendAsync(
            EstServer.Post("simpleenroll", World.Request(_key), await _world.Open()), stop.Token);
        await issuer.Started.Task.WaitAsync(TimeSpan.FromSeconds(10), Cancellation);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        await Task.Delay(200, Cancellation);
        issuer.Finish.SetResult();
        for (var i = 0; i < 100 && _world.Store.Current.Enrollments.Values.Single().InProgress; i++)
        {
            await Task.Delay(50, Cancellation);
        }

        Assert.Equal(EnrollmentState.Issued, _world.Store.Current.Enrollments.Values.Single().State);
    }

    [Theory]
    [Trait("Requirement", "P-01"), Trait("Requirement", "P-04"), Trait("Requirement", "P-05")]
    [InlineData(SslProtocols.Tls12, true, 200)]
    [InlineData(SslProtocols.Tls12, false, 400)]
    [InlineData(SslProtocols.Tls13, false, 400)]
    public async Task P01_channel_binding_value_is_checked(SslProtocols protocol, bool correct, int status)
    {
        await using var server = await EstServer.Start(_world);
        var code = await _world.Open();
        using var socket = new TcpClient();
        await socket.ConnectAsync(IPAddress.Loopback, server.Address.Port, Cancellation);
        await using var tls = new SslStream(socket.GetStream(), false, server.IsExpectedServer);
        await tls.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions { TargetHost = "localhost", EnabledSslProtocols = protocol }, Cancellation);
        var value = correct
            ? TlsUnique.Read(tls.TransportContext.GetChannelBinding(ChannelBindingKind.Unique))
            : new byte[12];
        Assert.False(correct && value.Length == 0);

        var body = EstBase64.Encode(WithChallenge(Convert.ToBase64String(value)));
        var credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes($"sw-lab-01:{code}"));
        await tls.WriteAsync(
            Encoding.ASCII.GetBytes(
                "POST /.well-known/est/simpleenroll HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                + $"Authorization: Basic {credentials}\r\nContent-Type: application/pkcs10\r\n"
                + $"Content-Length: {body.Length}\r\n\r\n"),
            Cancellation);
        await tls.WriteAsync(body, Cancellation);
        using var reader = new StreamReader(tls);
        var response = await reader.ReadToEndAsync(Cancellation);
        Assert.StartsWith($"HTTP/1.1 {status} ", response, StringComparison.Ordinal);
        if (status == 400)
        {
            Assert.Contains("channel binding", response, StringComparison.Ordinal);
        }
    }

    [Fact, Trait("Requirement", "T-02")]
    public async Task T02_TLS_1_1_is_refused()
    {
        await using var server = await EstServer.Start(_world);
#pragma warning disable SYSLIB0039, CA5397 // The obsolete version is the subject of the test.
        using var client = server.Client(SslProtocols.Tls11);
#pragma warning restore SYSLIB0039, CA5397
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("cacerts", Cancellation));
    }

    [Fact, Trait("Requirement", "T-01")]
    public async Task T01_plain_HTTP_gets_no_answer()
    {
        await using var server = await EstServer.Start(_world);
        using var client = new HttpClient();
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(
            new Uri($"http://127.0.0.1:{server.Address.Port}/.well-known/est/cacerts"), Cancellation));
    }

    [Fact]
    public async Task One_address_cannot_take_all_the_connections()
    {
        await using var server = await EstServer.Start(_world);
        await SilentConnections.Check(server.Address, 50, async source =>
        {
            using var client = server.Client(source: source);
            using var response = await client.GetAsync("cacerts", Cancellation);
            return response.StatusCode == HttpStatusCode.OK;
        });
    }

    private byte[] WithChallenge(string value)
    {
        var request = new CertificateRequest(World.Subject, _key, HashAlgorithmName.SHA384);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.PrintableString, value);
        request.OtherRequestAttributes.Add(new(Oids.ChallengePassword, writer.Encode()));
        return request.CreateSigningRequest();
    }

    private sealed class BrokenIssuer : ICertificateIssuer
    {
        public Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken) =>
            throw new IOException("internal detail");

        public Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
            throw new IOException("internal detail");
    }

    private sealed class SlowIssuer(LabAuthority authority) : ICertificateIssuer
    {
        public TaskCompletionSource Started { get; } = new();

        public TaskCompletionSource Finish { get; } = new();

        public async Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken)
        {
            Started.SetResult();
            await Finish.Task.WaitAsync(cancellationToken);
            return await authority.SubmitAsync(request, cancellationToken);
        }

        public Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class BrokenDecisions : IEnrollmentDecisions
    {
        public Task<EstLabelSettings?> GetLabelAsync(string? label, CancellationToken cancellationToken) =>
            throw new IOException("internal detail");

        public Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken cancellationToken) =>
            throw new IOException("internal detail");

        public Task<DeliveryDecision> CompleteAsync(
            Guid enrollmentId, AuthorityOutcome outcome, CancellationToken cancellationToken) =>
            throw new IOException("internal detail");
    }
}

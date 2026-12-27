//===============================================================================================================
// Name        : EncodingTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the encoding of the EST messages.
// Description : Compared with the platform and with the example of RFC 8951.
// Usage       : dotnet run --project tests/Protocol -- -class AegisEST.Tests.Protocol.EncodingTests
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisEST.Protocol;

namespace AegisEST.Tests.Protocol;

/// <summary>Bodies of the EST messages: base64, certificates and request attributes.</summary>
public class EncodingTests
{
    [Theory, Trait("Requirement", "T-14")]
    [InlineData("AQIDBA==")]
    [InlineData("AQID\r\nBA==\r\n")]
    [InlineData(" AQ\tID\nBA = = ")]
    public void T14_white_space_is_ignored(string body)
    {
        Assert.True(EstBase64.TryDecode(Encoding.ASCII.GetBytes(body), out var der));
        Assert.Equal([1, 2, 3, 4], der);
    }

    [Theory]
    [InlineData("")]
    [InlineData("\r\n")]
    [InlineData("AQIDBA")]
    [InlineData("AQID*A==")]
    [InlineData("AQID-_==")]
    [InlineData("AQIDBA==AQID")]
    public void Invalid_base64_is_refused(string body) =>
        Assert.False(EstBase64.TryDecode(Encoding.ASCII.GetBytes(body), out _));

    [Fact]
    public void Base64_round_trip()
    {
        var data = RandomNumberGenerator.GetBytes(1000);
        Assert.True(EstBase64.TryDecode(EstBase64.Encode(data), out var der));
        Assert.Equal(data, der);
    }

    [Theory, Trait("Requirement", "C-03"), Trait("Requirement", "E-08")]
    [InlineData(1)]
    [InlineData(3)]
    public void C03_E08_certs_only_response_is_readable(int count)
    {
        var certificates = Enumerable.Range(0, count).Select(i => CreateCertificate($"CN=ca{i}.example.com")).ToList();

        var message = CertsOnlyMessage.Encode(certificates);

        Assert.Equal(X509ContentType.Pkcs7, X509Certificate2.GetCertContentType(message));
#pragma warning disable SYSLIB0057 // The replacement does not read PKCS #7, and this input is our own.
        var read = new X509Certificate2Collection();
        read.Import(message);
#pragma warning restore SYSLIB0057
        Assert.Equal(
            certificates.Select(Convert.ToHexString).Order(),
            read.Select(c => Convert.ToHexString(c.RawData)).Order());
    }

    [Fact]
    public void Certs_only_response_is_never_empty() =>
        Assert.Throws<ArgumentException>(() => CertsOnlyMessage.Encode([]));

    [Fact, Trait("Requirement", "A-02"), Trait("Requirement", "A-04"), Trait("Requirement", "P-03")]
    public void A02_A04_P03_attributes_match_the_example_of_RFC_8951()
    {
        const string expected = "MEEGCSqGSIb3DQEJBzASBgcqhkjOPQIBMQcGBSuBBAAiMBYGCSqGSIb3DQEJDjEJBgcrBgEBAQEWBggqhkjOPQQDAw==";

        var actual = new CsrAttributes()
            .RequireChannelBinding()
            .RequireCurve("1.3.132.0.34")
            .RequestExtension("1.3.6.1.1.1.1.22")
            .AddOid("1.2.840.10045.4.3.3")
            .Encode();

        Assert.Equal(expected, Encoding.ASCII.GetString(EstBase64.Encode(actual)));
    }

    [Fact, Trait("Requirement", "A-05")]
    public void A05_only_one_extension_request_with_one_value()
    {
        var attributes = new CsrAttributes().RequestExtension("2.5.29.17");

        Assert.Throws<InvalidOperationException>(() => attributes.RequestExtension("2.5.29.15"));
        Assert.Throws<InvalidOperationException>(
            () => new CsrAttributes().AddAttribute("1.2.840.113549.1.9.14", "2.5.29.17", "2.5.29.15"));
    }

    private static byte[] CreateCertificate(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA384);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        return certificate.RawData;
    }
}

//===============================================================================================================
// Name        : RequestPolicyTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the rules for the requests.
// Description : Keys, signatures, attributes and extensions, and names of a renewal.
// Usage       : dotnet run --project tests/Security -- -class AegisEST.Tests.Security.RequestPolicyTests
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Tests.Security;

/// <summary>What a request may contain, and what a renewal must keep.</summary>
public class RequestPolicyTests
{
    private static readonly RequestPolicy Policy = new();

    [Fact]
    public void P384_with_SHA256_or_SHA384_is_accepted()
    {
        Assert.Empty(Policy.Check(Requests.Read(Requests.Create())));
        Assert.Empty(Policy.Check(Requests.Read(Requests.Create(hash: HashAlgorithmName.SHA256))));
    }

    [Fact]
    public void RSA_key_is_refused()
    {
        using var rsa = RSA.Create(2048);
        var violations = Violations(Requests.Create(key: rsa));
        Assert.Contains(RequestViolation.KeyNotAccepted, violations);
        Assert.Contains(RequestViolation.SignatureNotAccepted, violations);
    }

    [Fact]
    public void P256_key_is_refused_unless_the_profile_allows_it()
    {
        var der = Requests.Create(curve: ECCurve.NamedCurves.nistP256);
        Assert.Equal([RequestViolation.KeyNotAccepted], Violations(der));
        Assert.Empty(new RequestPolicy { Curves = ["1.2.840.10045.3.1.7"] }.Check(Requests.Read(der)));
    }

    [Fact]
    public void SHA1_signature_is_refused() =>
        Assert.Equal([RequestViolation.SignatureNotAccepted], Violations(Requests.CreateRaw(_ => { }, sha1: true)));

    [Fact, Trait("Requirement", "E-06")]
    public void E06_subject_change_is_refused() => Assert.Equal(
        [RequestViolation.SubjectChangeRequested],
        Violations(Requests.Create(attributes: [Requests.TextAttribute(Oids.ChangeSubjectName, "x")])));

    [Theory]
    [InlineData("1.3.6.1.4.1.311.2.1.14")] // Microsoft form of the extension request
    [InlineData("1.3.6.1.4.1.311.13.2.1")] // Microsoft enrollment name and value, can name a template
    public void Attribute_that_the_authority_could_obey_is_refused(string oid) => Assert.Equal(
        [new RequestFinding(RequestViolation.AttributeNotAccepted, oid)],
        Policy.Check(Requests.Read(Requests.Create(attributes: [Requests.TextAttribute(oid, "x")]))));

    [Theory]
    [InlineData("1.3.6.1.4.1.311.25.2")] // Security identifier of a directory account
    [InlineData("1.3.6.1.4.1.311.20.2")] // Certificate template name
    public void Extension_that_the_authority_could_obey_is_refused(string oid) => Assert.Equal(
        [new RequestFinding(RequestViolation.ExtensionNotAccepted, oid)],
        Policy.Check(Requests.Read(Requests.Create(extensions: [new X509Extension(oid, [5, 0], false)]))));

    [Fact]
    public void Authority_certificate_is_refused() => Assert.Equal(
        [RequestViolation.AuthorityRequested],
        Violations(Requests.Create(extensions: [new X509BasicConstraintsExtension(true, false, 0, true)])));

    [Fact]
    public void Other_extended_key_usage_is_refused() => Assert.Equal(
        [new RequestFinding(RequestViolation.ExtendedKeyUsageNotAccepted, "1.3.6.1.4.1.311.20.2.2")],
        Policy.Check(Requests.Read(Requests.Create(extensions:
        [
            new X509EnhancedKeyUsageExtension([new Oid(Oids.ClientAuthentication), new Oid("1.3.6.1.4.1.311.20.2.2")], false),
        ]))));

    [Fact, Trait("Requirement", "E-05")]
    public void E05_renewal_keeps_the_same_names()
    {
        using var current = CreateCertificate(new X500DistinguishedName(Requests.Subject), "sw-lab-01.example.com");

        Assert.Empty(RequestPolicy.CheckRenewal(Requests.Read(Requests.Create()), current));
        Assert.Equal(
            [RequestViolation.SubjectMismatch],
            Renewal(Requests.Create(subject: "CN=sw-lab-02.example.com, O=Example"), current));
        Assert.Equal(
            [RequestViolation.AlternativeNameMismatch],
            Renewal(Requests.Create(dns: "sw-lab-02.example.com"), current));
        Assert.Equal([RequestViolation.AlternativeNameMismatch], Renewal(Requests.Create(dns: null), current));
    }

    [Fact, Trait("Requirement", "E-05")]
    public void E05_names_are_compared_by_value_not_by_encoding()
    {
        var utf8 = EncodeName(UniversalTagNumber.UTF8String, "sw-lab-01.example.com");
        var printable = EncodeName(UniversalTagNumber.PrintableString, "sw-lab-01.example.com");

        Assert.NotEqual(utf8, printable);
        Assert.True(SubjectName.AreEqual(utf8, printable));
        Assert.False(SubjectName.AreEqual(utf8, EncodeName(UniversalTagNumber.UTF8String, "SW-LAB-01.example.com")));
    }

    private static byte[] EncodeName(UniversalTagNumber type, string value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("2.5.4.3");
            writer.WriteCharacterString(type, value);
        }

        return writer.Encode();
    }

    private static X509Certificate2 CreateCertificate(X500DistinguishedName subject, string dns)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(dns);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
    }

    private static IEnumerable<RequestViolation> Violations(byte[] der) =>
        Policy.Check(Requests.Read(der)).Select(f => f.Violation);

    private static IEnumerable<RequestViolation> Renewal(byte[] der, X509Certificate2 current) =>
        RequestPolicy.CheckRenewal(Requests.Read(der), current).Select(f => f.Violation);
}

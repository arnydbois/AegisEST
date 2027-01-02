//===============================================================================================================
// Name        : CertificateEnrollmentTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the request for the HTTPS certificate of a server.
// Description : Choice of the templates and content of the request. A real authority is used in AdcsTests.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.CertificateEnrollmentTests
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>What the assistant asks the authority for.</summary>
public sealed class CertificateEnrollmentTests
{
    private const string Server = "1.3.6.1.5.5.7.3.1";
    private const string Client = "1.3.6.1.5.5.7.3.2";

    [Theory]
    [InlineData("msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P384`msPKI-Hash-Algorithm`PZPWSTR`SHA384`", 384, "ECDSA", 384)]
    [InlineData("msPKI-Hash-Algorithm`PZPWSTR`SHA256`msPKI-Asymmetric-Algorithm`PZPWSTR`ECDH_P256`", 256, "ECDSA", 256)]
    [InlineData("msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`", 4096, "RSA", 4096)]
    [InlineData("", 2048, "RSA", 3072)]
    public void Key_is_the_one_that_the_template_wants(string policies, int keySize, string algorithm, int size) =>
        Assert.Equal(
            new("Web", "Web server", algorithm, size),
            CertificateEnrollment.Read("Web", "Web server", [Client, Server], 1, 0, 0, keySize, policies));

    [Theory]
    [InlineData(Client, 1, 0, 0, "")] // Not for a server.
    [InlineData(Server, 0, 0, 0, "")] // The directory gives the name.
    [InlineData(Server, 1, 2, 0, "")] // A manager approves each request.
    [InlineData(Server, 1, 0, 1, "")] // An enrollment agent signs each request.
    [InlineData(Server, 1, 0, 0, "msPKI-Asymmetric-Algorithm`PZPWSTR`DSA`")]
    public void Other_templates_are_not_offered(string usage, int name, int enrollment, int signatures, string policies) =>
        Assert.Null(CertificateEnrollment.Read("Web", "Web server", [usage], name, enrollment, signatures, 384, policies));

    [Theory]
    [InlineData("est.example.com", "CN=est.example.com")]
    [InlineData("a-very-long-name-for-a-server.in-a-very-long-domain.of-a-company.example.com", "")]
    public void Request_holds_the_name_and_the_usage_of_a_server(string name, string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = CertificateRequest.LoadSigningRequest(
            CertificateEnrollment.Write(key, name), HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal(subject, request.SubjectName.Name);
        var names = new X509SubjectAlternativeNameExtension(request.CertificateExtensions.Single(e => e.Oid!.Value == "2.5.29.17").RawData);
        Assert.Equal([name], names.EnumerateDnsNames());
        Assert.Contains(request.CertificateExtensions, e => e.Oid!.Value == "2.5.29.37");
    }

    [Theory]
    [InlineData("est.example.com", true)]
    [InlineData("est", false)]
    [InlineData("est.example.com\nSAN:dns=other.example.com", false)]
    public void Name_is_checked(string name, bool accepted) => Assert.Equal(accepted, CertificateEnrollment.Check(name) is null);
}

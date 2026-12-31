//===============================================================================================================
// Name        : ServerChecksTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the checks made before the installation.
// Description : Rights on a template, certificates and ports. The questions to a domain need one: only the way that a
//               server without domain reports them is tested.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.ServerChecksTests
//===============================================================================================================

using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using AegisEST.Installation;

namespace AegisEST.Tests.Integration;

/// <summary>What the assistant tells before it changes anything.</summary>
public class ServerChecksTests
{
    private const string Account = "S-1-5-21-1-2-3-1104";
    private const string Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
    private const string Autoenroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";

    [Theory]
    [InlineData($"D:(OA;;CR;{Enroll};;{Account})", true)]
    // Through a group of the account.
    [InlineData($"D:(OA;;CR;{Enroll};;S-1-5-11)", true)]
    // Every extended right, and full control.
    [InlineData($"D:(A;;CR;;;{Account})", true)]
    [InlineData($"D:(A;;GACR;;;{Account})", true)]
    [InlineData($"D:(OA;;CR;{Autoenroll};;{Account})", false)]
    [InlineData($"D:(A;;RP;;;{Account})", false)]
    [InlineData($"D:(OA;;CR;{Enroll};;S-1-5-21-1-2-3-9999)", false)]
    [InlineData($"D:(OD;;CR;{Enroll};;S-1-5-11)(OA;;CR;{Enroll};;{Account})", false)]
    [SupportedOSPlatform("windows")]
    public void Right_to_enroll_is_read_as_the_authority_does(string rights, bool expected)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs Windows.");
        var descriptor = new RawSecurityDescriptor(rights);
        var content = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(content, 0);
        HashSet<SecurityIdentifier> identities = [new(Account), new("S-1-5-11")];
        Assert.Equal(expected, DomainDirectory.CanEnroll(content, identities));
    }

    [Theory]
    [InlineData($"D:(A;;0x1;;;{Account})", "GoodManageCa")]
    [InlineData("D:(A;;0x101;;;S-1-5-11)", "GoodManageCa")]
    [InlineData($"D:(A;;0x3;;;{Account})", "TooManyRights")]
    [InlineData($"D:(A;;0x200;;;{Account})", "NoManageCa")]
    [InlineData($"D:(D;;0x1;;;S-1-5-11)(A;;0x1;;;{Account})", "NoManageCa")]
    [InlineData("D:(A;;0x3;;;BA)", "NoManageCa")]
    [SupportedOSPlatform("windows")]
    public void Publisher_only_needs_to_manage_the_authority(string rights, string expected)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs Windows.");
        var descriptor = new RawSecurityDescriptor(rights);
        var content = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(content, 0);
        HashSet<SecurityIdentifier> identities = [new(Account), new("S-1-5-11")];
        Assert.Equal(expected, PublisherInstallation.Describe(content, identities, "account").Text);
    }

    [Fact]
    public void Certificate_must_be_valid_for_the_name_and_for_a_server()
    {
        var now = DateTimeOffset.UtcNow;
        using var good = Create("1.3.6.1.5.5.7.3.1", now.AddDays(1));
        Assert.Equal("GoodCertificate", ServerCertificates.Check(good, "est.example.com", now).Text);
        Assert.Equal("GoodCertificate", ServerCertificates.Check(good, "", now).Text);
        Assert.Equal("OtherCertificate", ServerCertificates.Check(good, "other.example.com", now).Text);
        Assert.Equal("ExpiredCertificate", ServerCertificates.Check(good, "est.example.com", now.AddDays(2)).Text);
        Assert.Equal(["est.example.com"], ServerCertificates.Describe(good).Names);

        using var client = Create("1.3.6.1.5.5.7.3.2", now.AddDays(1));
        Assert.Equal("ClientCertificate", ServerCertificates.Check(client, "est.example.com", now).Text);
        using var bare = X509CertificateLoader.LoadCertificate(good.RawData);
        Assert.Equal(FindingLevel.Error, ServerCertificates.Check(bare, "est.example.com", now).Level);
    }

    [Theory]
    [InlineData("0.0.0.0:443", "192.0.2.1:443", true)]
    [InlineData("[::]:443", "192.0.2.1:443", true)]
    [InlineData("192.0.2.1:443", "192.0.2.1:443", true)]
    [InlineData("192.0.2.1:443", "192.0.2.2:443", false)]
    [InlineData("0.0.0.0:443", "0.0.0.0:8443", false)]
    [SupportedOSPlatform("windows")]
    public void Port_is_taken_by_a_program_on_the_same_address(string used, string wanted, bool expected) =>
        Assert.Equal(expected, ServerChecks.Overlaps(IPEndPoint.Parse(used), IPEndPoint.Parse(wanted)));

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Unknown_accounts_prevent_the_installation_and_a_missing_domain_does_not()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Needs Windows.");
        var findings = ServerChecks.Run(
            new()
            {
                ControlAccount = @"UNKNOWN\nobody$",
                GatewayAccount = @"NT AUTHORITY\LocalService",
                Authority = @"ca.example.com\Example CA",
                Administrators = [@"BUILTIN\Administrators", @"UNKNOWN\group"],
            },
            "missing.example.invalid",
            null);
        Assert.Equal(
            ["UnknownAccount", "UnknownMember"],
            findings.Where(f => f.Level == FindingLevel.Error).Select(f => f.Text));
        Assert.Contains(findings, f => f.Text == "KnownMember");
        Assert.Contains(findings, f => f.Text == "UnknownName");
        Assert.All(findings, f => Assert.False(string.IsNullOrEmpty(f.Text)));
    }

    /// <summary>Creates a certificate for one usage.</summary>
    private static X509Certificate2 Create(string usage, DateTimeOffset end)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=est", key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("est.example.com");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new(usage)], critical: false));
        return request.CreateSelfSigned(end.AddDays(-2), end);
    }
}

//===============================================================================================================
// Name        : World.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Situation in which most tests start.
// Description : One profile, two devices, a lab authority, a clock and a CRL answer that each test can change.
//===============================================================================================================

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Security;

namespace AegisEST.Tests.Unit;

/// <summary>One profile, two devices and a lab authority.</summary>
internal sealed class World : IDisposable
{
    // Names of the documentation only (example.com and 192.0.2.0/24): never those of a real network.
    public const string Profile = "web";
    public const string Dns = "sw-lab-01.example.com";
    public static readonly AuditAuthor Operator = new(AuditAuthorKind.Operator, "LAB\\operator");
    public const string Subject = "CN=sw-lab-01.example.com, O=Example";

    public World()
    {
        Authority = new(Clock);
        Service = new(Store, Revocation, Clock, new());
        Store.Change(d => d with
        {
            Labels = d.Labels.Add("", Profile).Add("web", Profile).Add("dot1x", "dot1x"),
            Profiles = d.Profiles
                .Add(Profile, new(Profile, "LabWeb") { Authorities = Authority.Chain })
                .Add("dot1x", new("dot1x", "LabDot1x") { Authorities = Authority.Chain }),
            Devices = d.Devices.Add(Device.Id, Device).Add(OtherDevice.Id, OtherDevice),
            DeviceProfiles = d.DeviceProfiles
                .Add((Device.Id, Profile), Allowed(Device.Id))
                .Add((OtherDevice.Id, Profile), Allowed(OtherDevice.Id)),
        });
    }

    /// <summary>Clock that the test moves by itself, so that no test has to wait.</summary>
    public Clock Clock { get; } = new();

    public ITestStore Store { get; } = TestStores.Create();

    /// <summary>Answer of the CRL, chosen by the test.</summary>
    public Revocations Revocation { get; } = new();

    public LabAuthority Authority { get; }

    public EnrollmentService Service { get; }

    public Device Device { get; } = new(Guid.NewGuid(), "sw-lab-01");

    public Device OtherDevice { get; } = new(Guid.NewGuid(), "sw-lab-02");

    /// <summary>Address that the next requests come from.</summary>
    public IPAddress Source { get; set; } = IPAddress.Parse("192.0.2.10");

    /// <summary>Label of the next requests.</summary>
    public string? Label { get; set; }

    /// <summary>Creates a key that the default policy accepts.</summary>
    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    /// <summary>Creates a request, with the names that the inventory allows unless others are given.</summary>
    public static byte[] Request(AsymmetricAlgorithm key, string subject = Subject, string? dns = Dns)
    {
        var name = new X500DistinguishedName(subject);
        var request = key is RSA rsa
            ? new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(name, (ECDsa)key, HashAlgorithmName.SHA256);
        if (dns is not null)
        {
            request.CertificateExtensions.Add(Names(dns));
        }

        return request.CreateSigningRequest();
    }

    /// <summary>Opens enrollment and gives the code.</summary>
    public async Task<string> Open(Device? device = null)
    {
        var code = await Service.OpenEnrollmentAsync(
            (device ?? Device).Id, Profile, Operator, TestContext.Current.CancellationToken);
        Assert.NotNull(code);
        return code;
    }

    /// <summary>Asks for a first certificate with a code.</summary>
    public Task<EnrollmentDecision> BeginEnroll(
        string code, byte[] request, string name = "sw-lab-01",
        ChannelBindingResult binding = ChannelBindingResult.NotProvided) =>
        Service.BeginAsync(
            new(EstOperation.SimpleEnroll, Label, request, Source, binding) { Credentials = new(name, code) }, TestContext.Current.CancellationToken);

    /// <summary>Asks for a renewal with the current certificate.</summary>
    public Task<EnrollmentDecision> BeginRenew(byte[]? certificate, byte[] request) =>
        Service.BeginAsync(
            new(EstOperation.SimpleReenroll, Label, request, Source, ChannelBindingResult.NotProvided)
            {
                ClientCertificate = certificate,
            },
            TestContext.Current.CancellationToken);

    /// <summary>Does what the gateway does after an approval.</summary>
    public async Task<DeliveryDecision> Submit(EnrollmentDecision decision, byte[] request)
    {
        var approved = Assert.IsType<EnrollmentDecision.Approved>(decision);
        Assert.Null(approved.PendingRequest);
        var outcome = await Authority.SubmitAsync(
            new(request, approved.AuthorityProfile, approved.EnrollmentId), TestContext.Current.CancellationToken);
        return await Service.CompleteAsync(approved.EnrollmentId, outcome, TestContext.Current.CancellationToken);
    }

    /// <summary>Enrolls a device from the code to the certificate.</summary>
    public async Task<byte[]> Enroll(ECDsa key, Device? device = null)
    {
        var request = Request(key);
        var code = await Open(device);
        var decision = await BeginEnroll(code, request, (device ?? Device).Name);
        return Assert.IsType<DeliveryDecision.Release>(await Submit(decision, request)).Certificate;
    }

    /// <summary>Changes the first device.</summary>
    public void Set(Func<Device, Device> change) =>
        Store.Change(d => d with { Devices = d.Devices.SetItem(Device.Id, change(d.Devices[Device.Id])) });

    /// <summary>Changes the main profile.</summary>
    public void Set(Func<CertificateProfile, CertificateProfile> change) =>
        Store.Change(d => d with { Profiles = d.Profiles.SetItem(Profile, change(d.Profiles[Profile])) });

    /// <summary>Changes what the first device may request.</summary>
    public void Set(Func<DeviceProfile, DeviceProfile> change) => Store.Change(d => d with
    {
        DeviceProfiles = d.DeviceProfiles.SetItem((Device.Id, Profile), change(d.DeviceProfiles[(Device.Id, Profile)])),
    });

    /// <summary>Finds what the inventory knows of a certificate.</summary>
    public CertificateRecord Record(byte[] certificate) =>
        Store.Current.Certificates[Convert.ToHexString(SHA256.HashData(certificate))];

    /// <summary>Changes the state of a certificate.</summary>
    public void SetState(byte[] certificate, CertificateState state)
    {
        var changed = Record(certificate) with { State = state };
        Store.Change(d => d with { Certificates = d.Certificates.SetItem(changed.Thumbprint, changed) });
    }

    public void Dispose()
    {
        Authority.Dispose();
        Store.Dispose();
    }

    /// <summary>Writes a DNS name as a request does.</summary>
    private static X509Extension Names(string dns)
    {
        var builder = new SubjectAlternativeNameBuilder();
        builder.AddDnsName(dns);
        return builder.Build();
    }

    /// <summary>Allows the names of the documentation.</summary>
    private static DeviceProfile Allowed(Guid device) => new(device, Profile)
    {
        Subjects = [new X500DistinguishedName(Subject).RawData],
        AlternativeNames = SubjectName.ReadAlternativeNames(Names(Dns).RawData),
    };
}

/// <summary>Clock that only moves when a test changes it.</summary>
internal sealed class Clock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Gives the same answer for every certificate.</summary>
internal sealed class Revocations : IRevocationStatus
{
    public RevocationAnswer Answer { get; set; } = RevocationAnswer.Good;

    public RevocationAnswer Check(X509Certificate2 certificate) => Answer;
}

/// <summary>Short forms of the most common checks.</summary>
internal static class Expect
{
    public static void Refused(RefusalReason reason, EnrollmentDecision decision) =>
        Assert.Equal(reason, Assert.IsType<EnrollmentDecision.Refused>(decision).Refusal.Reason);

    public static void Refused(RefusalReason reason, DeliveryDecision decision) =>
        Assert.Equal(reason, Assert.IsType<DeliveryDecision.Refused>(decision).Refusal.Reason);
}

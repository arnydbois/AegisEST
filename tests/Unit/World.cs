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

    public Clock Clock { get; } = new();

    public ITestStore Store { get; } = TestStores.Create();

    public Revocations Revocation { get; } = new();

    public LabAuthority Authority { get; }

    public EnrollmentService Service { get; }

    public Device Device { get; } = new(Guid.NewGuid(), "sw-lab-01");

    public Device OtherDevice { get; } = new(Guid.NewGuid(), "sw-lab-02");

    public IPAddress Source { get; set; } = IPAddress.Parse("192.0.2.10");

    public string? Label { get; set; }

    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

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

    public async Task<string> Open(Device? device = null)
    {
        var code = await Service.OpenEnrollmentAsync(
            (device ?? Device).Id, Profile, Operator, TestContext.Current.CancellationToken);
        Assert.NotNull(code);
        return code;
    }

    public Task<EnrollmentDecision> BeginEnroll(
        string code, byte[] request, string name = "sw-lab-01",
        ChannelBindingResult binding = ChannelBindingResult.NotProvided) =>
        Service.BeginAsync(
            new(EstOperation.SimpleEnroll, Label, request, Source, binding) { Credentials = new(name, code) }, TestContext.Current.CancellationToken);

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

    public async Task<byte[]> Enroll(ECDsa key, Device? device = null)
    {
        var request = Request(key);
        var code = await Open(device);
        var decision = await BeginEnroll(code, request, (device ?? Device).Name);
        return Assert.IsType<DeliveryDecision.Release>(await Submit(decision, request)).Certificate;
    }

    public void Set(Func<Device, Device> change) =>
        Store.Change(d => d with { Devices = d.Devices.SetItem(Device.Id, change(d.Devices[Device.Id])) });

    public void Set(Func<CertificateProfile, CertificateProfile> change) =>
        Store.Change(d => d with { Profiles = d.Profiles.SetItem(Profile, change(d.Profiles[Profile])) });

    public void Set(Func<DeviceProfile, DeviceProfile> change) => Store.Change(d => d with
    {
        DeviceProfiles = d.DeviceProfiles.SetItem((Device.Id, Profile), change(d.DeviceProfiles[(Device.Id, Profile)])),
    });

    public CertificateRecord Record(byte[] certificate) =>
        Store.Current.Certificates[Convert.ToHexString(SHA256.HashData(certificate))];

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

    private static X509Extension Names(string dns)
    {
        var builder = new SubjectAlternativeNameBuilder();
        builder.AddDnsName(dns);
        return builder.Build();
    }

    private static DeviceProfile Allowed(Guid device) => new(device, Profile)
    {
        Subjects = [new X500DistinguishedName(Subject).RawData],
        AlternativeNames = SubjectName.ReadAlternativeNames(Names(Dns).RawData),
    };
}

internal sealed class Clock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

internal sealed class Revocations : IRevocationStatus
{
    public RevocationAnswer Answer { get; set; } = RevocationAnswer.Good;

    public RevocationAnswer Check(X509Certificate2 certificate) => Answer;
}

internal static class Expect
{
    public static void Refused(RefusalReason reason, EnrollmentDecision decision) =>
        Assert.Equal(reason, Assert.IsType<EnrollmentDecision.Refused>(decision).Refusal.Reason);

    public static void Refused(RefusalReason reason, DeliveryDecision decision) =>
        Assert.Equal(reason, Assert.IsType<DeliveryDecision.Refused>(decision).Refusal.Reason);
}

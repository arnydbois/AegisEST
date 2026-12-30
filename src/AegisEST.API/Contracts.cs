//===============================================================================================================
// Name        : Contracts.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Requests and answers of the API.
// Description : Types that are written in JSON. Their comments are the descriptions published in
//               docs/api/openapi.json, which a test compares with the program: a change here must be made there
//               too.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.API;

/// <summary>The caller.</summary>
/// <param name="Name">Windows account, or <c>certificate:</c> and the name of the program.</param>
/// <param name="Roles">Roles.</param>
/// <param name="Session">Whether it signed in on this site, so that it can also sign out.</param>
public sealed record CallerView(string Name, IReadOnlyList<Role> Roles, bool Session);

/// <summary>Whether the caller is known, and how it can sign in.</summary>
/// <param name="Caller">The caller, if it is known and has a role.</param>
/// <param name="WindowsAccounts">Whether a Windows account can sign in. If not, a certificate is needed.</param>
public sealed record SessionView(CallerView? Caller, bool WindowsAccounts);

/// <summary>Name and password of a Windows account.</summary>
/// <param name="Name">Name, such as <c>EXAMPLE\alice</c>, <c>alice@example.com</c> or <c>alice</c>.</param>
/// <param name="Password">Password. It is only used to ask the domain, and never kept.</param>
public sealed record SignInRequest(string Name, string Password)
{
    /// <summary>Hides the password if the request is ever written somewhere.</summary>
    public override string ToString() => $"SignInRequest {{ Name = {Name} }}";
}

/// <summary>A device in a list.</summary>
/// <param name="Name">Name.</param>
/// <param name="State">State.</param>
/// <param name="StateReason">Reason of the ban.</param>
/// <param name="EnrollmentRequired">Whether the device must enroll again before it can renew.</param>
/// <param name="Profiles">Names of its profiles.</param>
/// <param name="FirstExpiry">End of validity of its current certificate that expires first.</param>
public sealed record DeviceItem(
    string Name, DeviceState State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    DateTimeOffset? FirstExpiry)
{
    internal static DeviceItem From(DeviceSummary summary) => new(
        summary.Device.Name, summary.Device.State, summary.Device.StateReason, summary.Device.EnrollmentRequired,
        summary.Profiles, summary.FirstExpiry);
}

/// <summary>Part of the list of devices. The next part starts after the last name.</summary>
/// <param name="Devices">Devices, by name.</param>
/// <param name="Total">Number of devices that match, on every page.</param>
public sealed record DevicePage(IReadOnlyList<DeviceItem> Devices, int Total);

/// <summary>A device.</summary>
/// <param name="Name">Name.</param>
/// <param name="State">State.</param>
/// <param name="StateReason">Reason of the ban.</param>
/// <param name="EnrollmentRequired">Whether the device must enroll again before it can renew.</param>
/// <param name="Profiles">Names of its profiles.</param>
/// <param name="OpenEnrollments">Codes that can still be used.</param>
/// <param name="Certificates">Certificates, the latest first.</param>
public sealed record DeviceView(
    string Name, DeviceState State, string? StateReason, bool EnrollmentRequired, IReadOnlyList<string> Profiles,
    IReadOnlyList<OpenEnrollment> OpenEnrollments, IReadOnlyList<CertificateView> Certificates);

/// <summary>A code that can still be used. The code itself is not kept.</summary>
/// <param name="Profile">Profile.</param>
/// <param name="ExpiresAt">End of validity.</param>
public sealed record OpenEnrollment(string Profile, DateTimeOffset ExpiresAt);

/// <summary>A certificate of a device.</summary>
/// <param name="SerialNumber">Serial number, in hexadecimal.</param>
/// <param name="Profile">Profile. Empty if the certificate was issued without AegisEST, then linked.</param>
/// <param name="NotBefore">Start of validity.</param>
/// <param name="NotAfter">End of validity. The state does not show that a certificate has expired.</param>
/// <param name="State">State.</param>
/// <param name="RevokedAt">Date on which the authority confirmed the revocation.</param>
/// <param name="PublishedAt">Date on which the certificate was first seen in a verified CRL.</param>
/// <param name="RevocationAttempts">Number of times that the revocation was asked for.</param>
/// <param name="RevocationError">Reason of the last failure.</param>
/// <param name="Subject">Name of the device in the certificate.</param>
/// <param name="Issuer">Name of the authority that signed it.</param>
/// <param name="Names">DNS names and IP addresses in the certificate.</param>
/// <param name="Fingerprint">SHA-256 fingerprint, in hexadecimal.</param>
/// <param name="Sha1Fingerprint">SHA-1 fingerprint, in hexadecimal, as many devices show it.</param>
/// <param name="Pem">The certificate, in PEM. It does not contain the private key, which stays in the device.</param>
public sealed record CertificateView(
    string SerialNumber, string Profile, DateTimeOffset NotBefore, DateTimeOffset NotAfter, CertificateState State,
    DateTimeOffset? RevokedAt, DateTimeOffset? PublishedAt, int RevocationAttempts, string? RevocationError,
    string Subject, string Issuer, IReadOnlyList<string> Names, string Fingerprint, string Sha1Fingerprint, string Pem)
{
    internal static CertificateView From(CertificateRecord record)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(record.Der);
        return new(
            certificate.SerialNumber, record.Profile, record.NotBefore, record.NotAfter, record.State,
            record.RevokedAt, record.PublishedAt, record.RevocationAttempts, record.RevocationError,
            certificate.SubjectName.Decode(X500DistinguishedNameFlags.None),
            certificate.IssuerName.Decode(X500DistinguishedNameFlags.None),
            ReadNames(certificate),
            certificate.GetCertHashString(HashAlgorithmName.SHA256),
            certificate.Thumbprint,
            PemEncoding.WriteString("CERTIFICATE", record.Der) + "\n");
    }

    /// <summary>
    /// Reads the alternative names. A linked certificate was not checked by AegisEST: names that cannot be read must not
    /// prevent an operator from seeing the device.
    /// </summary>
    private static IReadOnlyList<string> ReadNames(X509Certificate2 certificate)
    {
        try
        {
            return [.. certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>()
                .SelectMany(n => n.EnumerateDnsNames().Concat(n.EnumerateIPAddresses().Select(a => a.ToString())))];
        }
        catch (CryptographicException)
        {
            return [];
        }
    }
}

/// <summary>Enrollment to open.</summary>
/// <param name="Profile">Profile, which the device must have.</param>
public sealed record EnrollmentRequest(string Profile);

/// <summary>Enrollment opened.</summary>
/// <param name="UserName">User name that the device sends.</param>
/// <param name="Code">Code that the device sends as its password, once. It cannot be shown again.</param>
/// <param name="ExpiresAt">End of validity of the code.</param>
public sealed record EnrollmentOpened(string UserName, string Code, DateTimeOffset ExpiresAt);

/// <summary>Ban of a device.</summary>
/// <param name="Reason">Reason, of 500 characters at most.</param>
public sealed record BanRequest(string Reason);

/// <summary>Device banned.</summary>
/// <param name="CertificatesToRevoke">Number of certificates that the control program will revoke.</param>
public sealed record BanView(int CertificatesToRevoke);

/// <summary>A renewal that should have taken place.</summary>
/// <param name="Device">Name of the device.</param>
/// <param name="Profile">Profile.</param>
/// <param name="NotAfter">End of validity of the current certificate.</param>
public sealed record LateRenewal(string Device, string Profile, DateTimeOffset NotAfter);

/// <summary>A certificate of the authority that AegisEST should know but does not.</summary>
/// <param name="SerialNumber">Serial number, in hexadecimal.</param>
/// <param name="Kind">Why AegisEST should know it.</param>
/// <param name="Request">Number of the request at the authority.</param>
/// <param name="Requester">Account that made the request.</param>
/// <param name="CommonName">Name in the certificate.</param>
/// <param name="NotAfter">End of validity.</param>
/// <param name="FoundAt">Date on which it was found.</param>
public sealed record UnknownCertificateView(
    string SerialNumber, UnknownCertificateKind Kind, string Request, string Requester, string? CommonName,
    DateTimeOffset NotAfter, DateTimeOffset FoundAt)
{
    internal static UnknownCertificateView From(UnknownCertificate c) =>
        new(c.SerialNumber, c.Kind, c.Request, c.Requester, c.CommonName, c.NotAfter, c.FoundAt);
}

/// <summary>Unknown certificate to link to a device.</summary>
/// <param name="SerialNumber">Serial number, as the list of unknown certificates gives it.</param>
public sealed record CertificateLinkRequest(string SerialNumber);

/// <summary>Whether certificates are issued.</summary>
/// <param name="Stopped">Whether every enrollment and renewal is refused.</param>
/// <param name="Reason">Reason of the stop.</param>
/// <param name="StoppedBy">Account that stopped the issuance.</param>
/// <param name="StoppedAt">Date of the stop.</param>
/// <param name="Restore">
/// Whether the database was restored. The issuance cannot be resumed while the records of the authority are not read.
/// </param>
public sealed record IssuanceView(
    bool Stopped, string? Reason, string? StoppedBy, DateTimeOffset? StoppedAt, RestoreState Restore)
{
    internal static IssuanceView From(IssuanceStop? stop) => new(
        stop is not null, stop?.Reason, stop?.Author, stop?.At, stop?.Restore ?? RestoreState.None);
}

/// <summary>Stop of the issuance.</summary>
/// <param name="Reason">Reason, of 500 characters at most.</param>
public sealed record IssuanceStopRequest(string Reason);

/// <summary>What the control program knows of the authority.</summary>
/// <param name="Crls">Configured CRLs. Without any, every renewal is refused.</param>
/// <param name="CanRevoke">Whether an authority is configured. Without it, revocations wait.</param>
/// <param name="Records">Comparison with the records of the authority. Absent if no authority is configured.</param>
/// <param name="Revocations">Certificates to revoke, or revoked but not seen in a CRL yet.</param>
public sealed record AuthorityStatus(
    IReadOnlyList<CrlStatus> Crls, bool CanRevoke, RecordsStatus? Records,
    IReadOnlyList<UnfinishedRevocation> Revocations);

/// <summary>A revocation that is not finished.</summary>
/// <param name="Device">Name of the device.</param>
/// <param name="Profile">Profile. Empty if the certificate was issued without AegisEST, then linked.</param>
/// <param name="SerialNumber">Serial number, in hexadecimal.</param>
/// <param name="State">State.</param>
/// <param name="RevokedAt">Date on which the authority confirmed the revocation.</param>
/// <param name="Attempts">Number of times that the revocation was asked for.</param>
/// <param name="Error">Reason of the last failure.</param>
public sealed record UnfinishedRevocation(
    string Device, string Profile, string SerialNumber, CertificateState State, DateTimeOffset? RevokedAt,
    int Attempts, string? Error)
{
    internal static UnfinishedRevocation From(string device, CertificateRecord record)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(record.Der);
        return new(
            device, record.Profile, certificate.SerialNumber, record.State, record.RevokedAt,
            record.RevocationAttempts, record.RevocationError);
    }
}

/// <summary>Part of the audit log. The next part comes before the last number.</summary>
/// <param name="Events">Events, the latest first.</param>
public sealed record AuditPage(IReadOnlyList<AuditEventView> Events);

/// <summary>An event of the audit log.</summary>
/// <param name="Sequence">Number, without gaps.</param>
/// <param name="At">Date.</param>
/// <param name="AuthorKind">Kind of author.</param>
/// <param name="AuthorName">Account or device. Absent for a client that did not prove who it is.</param>
/// <param name="Action">What happened.</param>
/// <param name="Result">How it ended.</param>
/// <param name="Source">Address of the author.</param>
/// <param name="Device">Device concerned.</param>
/// <param name="Profile">Profile concerned.</param>
/// <param name="SerialNumber">Certificate concerned.</param>
/// <param name="OperationId">Identifier shared by a request and its result.</param>
/// <param name="Detail">Reason or description, in English.</param>
/// <param name="Hash">Hash, which covers the previous event.</param>
public sealed record AuditEventView(
    long Sequence, DateTimeOffset At, AuditAuthorKind AuthorKind, string? AuthorName, AuditAction Action,
    AuditResult Result, string? Source, string? Device, string? Profile, string? SerialNumber, Guid? OperationId,
    string? Detail, string Hash)
{
    internal static AuditEventView From(AuditEvent audit)
    {
        var entry = audit.Entry;
        return new(
            audit.Sequence, entry.At, entry.Author.Kind, entry.Author.Name, entry.Action, entry.Result, entry.Source,
            entry.Device, entry.Profile, entry.SerialNumber, entry.OperationId, entry.Detail, audit.Hash);
    }
}

/// <summary>A profile to save. It replaces the previous settings, labels included.</summary>
public sealed record ProfileRequest : ProfileSettings
{
    /// <summary>Certificates of the accepted authorities, in PEM, up to and including the root.</summary>
    public required string Authorities { get; init; }

    internal CertificateProfile Convert(string name) => Convert(name, [Authorities]);
}

/// <summary>A profile.</summary>
public sealed record ProfileView : ProfileSettings
{
    /// <summary>Name.</summary>
    public required string Name { get; init; }

    /// <summary>Certificates of the accepted authorities, in PEM.</summary>
    public required string Authorities { get; init; }

    /// <summary>What these certificates are.</summary>
    public required IReadOnlyList<AuthorityView> AuthorityCertificates { get; init; }

    internal static ProfileView From(CertificateProfile profile, IReadOnlyList<string?> labels) => new()
    {
        Name = profile.Name,
        AuthorityProfile = profile.AuthorityProfile,
        Authorities = string.Join('\n', profile.Authorities.Select(a => PemEncoding.WriteString("CERTIFICATE", a))),
        AuthorityCertificates = [.. profile.Authorities.Select(AuthorityView.From)],
        Labels = [.. labels.OfType<string>()],
        Default = labels.Contains(null),
        ExtendedKeyUsages = profile.ExtendedKeyUsages,
        MaximumValidityDays = (int)profile.MaximumValidity.TotalDays,
        KeyReuse = profile.KeyReuse,
        MaximumKeyAgeDays = (int)profile.MaximumKeyAge.TotalDays,
        ChannelBindingRequired = profile.ChannelBindingRequired,
        DnsDomains = profile.DnsDomains,
    };
}

/// <summary>Certificate of an authority.</summary>
/// <param name="Subject">Name of the authority.</param>
/// <param name="Fingerprint">SHA-256 fingerprint, in hexadecimal.</param>
/// <param name="Sha1Fingerprint">SHA-1 fingerprint, in hexadecimal. Network devices often display this one.</param>
/// <param name="NotAfter">End of validity.</param>
/// <param name="IsRoot">Whether this authority signed its own certificate: devices import the root.</param>
/// <param name="Pem">The certificate, in PEM.</param>
public sealed record AuthorityView(
    string Subject, string Fingerprint, string Sha1Fingerprint, DateTimeOffset NotAfter, bool IsRoot, string Pem)
{
    internal static AuthorityView From(byte[] der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return new(
            certificate.SubjectName.Decode(X500DistinguishedNameFlags.None),
            certificate.GetCertHashString(HashAlgorithmName.SHA256),
            certificate.Thumbprint,
            certificate.NotAfter.ToUniversalTime(),
            certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData),
            // A device reads the last line only when it ends.
            PemEncoding.WriteString("CERTIFICATE", der) + "\n");
    }
}

/// <summary>What a device may request with a profile.</summary>
public sealed record DeviceAuthorization : AuthorizationSettings
{
    /// <summary>Creates an empty authorization.</summary>
    public DeviceAuthorization()
    {
    }

    [System.Diagnostics.CodeAnalysis.SetsRequiredMembers]
    private DeviceAuthorization(string profile, AuthorizationSettings allowed)
        : base(allowed) => Profile = profile;

    /// <summary>Name of the profile.</summary>
    public required string Profile { get; init; }

    internal static DeviceAuthorization Read(DeviceProfile allowed) => new(allowed.Profile, From(allowed));
}

/// <summary>A device to add or change.</summary>
public sealed record DeviceRequest
{
    /// <summary>Name, which the device also sends as its user name.</summary>
    public required string Name { get; init; }

    /// <summary>What the device may request.</summary>
    public IReadOnlyList<DeviceAuthorization> Profiles { get; init; } = [];
}

/// <summary>Devices to import.</summary>
/// <param name="Devices">Devices, 1000 at most. The profiles that a device already has are never removed.</param>
public sealed record DeviceImport(IReadOnlyList<DeviceRequest> Devices);

/// <summary>Result of an import.</summary>
/// <param name="Added">Number of new devices.</param>
/// <param name="Changed">Number of existing devices that may now request something else.</param>
/// <param name="Unchanged">Number of existing devices for which nothing changed.</param>
public sealed record DeviceImportResult(int Added, int Changed, int Unchanged);

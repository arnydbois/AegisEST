//===============================================================================================================
// Name        : LabAuthority.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Certification authority for the tests.
// Description : Created in memory for each test. It can make mistakes on purpose, and publishes CRLs.
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.CA;
using AegisEST.Security;

namespace AegisEST.Tests.Unit;

/// <summary>Disposable authority: a root and an issuing authority, created for each test. Its mistakes are chosen.</summary>
internal sealed class LabAuthority : ICertificateIssuer, IDisposable
{
    private readonly TimeProvider _clock;
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _issuer;

    public LabAuthority(TimeProvider clock)
    {
        _clock = clock;
        var now = clock.GetUtcNow();

        // On Windows, .NET installs the authorities of a TLS certificate. With one name for hundreds of keys, Windows
        // can no longer build any chain.
        var name = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        _root = AuthorityRequest($"CN=Lab root {name}", _rootKey).CreateSelfSigned(now.AddYears(-1), now.AddYears(20));
        _issuer = AuthorityRequest($"CN=Lab issuing authority {name}", _key)
            .Create(_root, now.AddDays(-30), now.AddYears(15), [1]);
    }

    /// <summary>Issuing authority, then root.</summary>
    public IReadOnlyList<byte[]> Chain => [_issuer.RawData, _root.RawData];

    /// <summary>Number of requests received, to check that none is sent twice.</summary>
    public int Submissions { get; private set; }

    /// <summary>Answer to give instead of a certificate.</summary>
    public AuthorityOutcome? Answer { get; set; }

    // Mistakes that a badly configured authority could make. By default, there is none.
    public HashAlgorithmName Hash { get; set; } = HashAlgorithmName.SHA384;

    public string? Subject { get; set; }

    public bool KeepNames { get; set; } = true;

    public bool OtherKey { get; set; }

    public bool AsAuthority { get; set; }

    public string[] Usages { get; set; } = [Oids.ServerAuthentication, Oids.ClientAuthentication];

    public TimeSpan Backdating { get; set; } = TimeSpan.FromMinutes(10);

    public TimeSpan Validity { get; set; } = TimeSpan.FromDays(730);

    public Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken)
    {
        Submissions++;
        return Task.FromResult(Answer ?? Issue(request.Request));
    }

    /// <summary>Request to certify when a pending result is retrieved.</summary>
    public byte[]? Held { get; set; }

    public Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
        Task.FromResult<AuthorityOutcome>(Held is null ? new AuthorityOutcome.Pending(id) : Issue(Held));

    /// <summary>Issues a certificate, with the chosen mistakes.</summary>
    public AuthorityOutcome.Issued Issue(byte[] der)
    {
        // The signature of the request was checked before, so this authority only copies what it needs.
        var request = CertificateRequest.LoadSigningRequest(
            der, Hash, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var issued = new CertificateRequest(
            Subject is null ? request.SubjectName : new X500DistinguishedName(Subject),
            OtherKey ? new PublicKey(other) : request.PublicKey,
            Hash);
        foreach (var extension in request.CertificateExtensions.Where(
            e => KeepNames && e.Oid!.Value == Oids.SubjectAlternativeName))
        {
            issued.CertificateExtensions.Add(extension);
        }

        issued.CertificateExtensions.Add(new X509BasicConstraintsExtension(AsAuthority, false, 0, true));
        issued.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([.. Usages.Select(u => new Oid(u))], false));
        if (CrlAddress is not null)
        {
            issued.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([CrlAddress]));
        }

        var start = _clock.GetUtcNow() - Backdating;
        using var certificate = issued.Create(
            _issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(_key), start, start + Validity,
            RandomNumberGenerator.GetBytes(16));
        return new(certificate.RawData, new("7"));
    }

    /// <summary>Address written in the certificates as their CRL distribution point.</summary>
    public string? CrlAddress { get; set; }

    /// <summary>Publishes a CRL, built by .NET.</summary>
    public byte[] Crl(int number, params byte[][] revoked)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var der in revoked)
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            builder.AddEntry(certificate, _clock.GetUtcNow(), X509RevocationReason.KeyCompromise);
        }

        var now = _clock.GetUtcNow();
        return builder.Build(
            _issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(_key), number, now.AddDays(7),
            HashAlgorithmName.SHA384,
            X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(
                _issuer.IssuerName, _issuer.SerialNumberBytes.Span),
            now.AddMinutes(-10));
    }

    /// <summary>Publishes a delta CRL, which .NET cannot build. It is valid for one day.</summary>
    /// <param name="number">Number of the list.</param>
    /// <param name="baseNumber">Number of the oldest complete CRL that it completes.</param>
    /// <param name="revoked">Certificates revoked since.</param>
    /// <param name="removed">Certificates that were on hold in the complete CRL, and no longer are.</param>
    public byte[] DeltaCrl(int number, int baseNumber, byte[][] revoked, byte[][]? removed = null)
    {
        var now = _clock.GetUtcNow();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            Algorithm(writer);
            writer.WriteEncodedValue(_issuer.SubjectName.RawData);
            writer.WriteUtcTime(now.AddMinutes(-10));
            writer.WriteUtcTime(now.AddDays(1));
            var entries = revoked.Select(c => (Certificate: c, Reason: X509RevocationReason.KeyCompromise))
                .Concat((removed ?? []).Select(c => (c, X509RevocationReason.RemoveFromCrl))).ToList();
            if (entries.Count > 0)
            {
                using (writer.PushSequence())
                {
                    foreach (var (der, reason) in entries)
                    {
                        using var certificate = X509CertificateLoader.LoadCertificate(der);
                        using (writer.PushSequence())
                        {
                            writer.WriteInteger(certificate.SerialNumberBytes.Span);
                            writer.WriteUtcTime(now);
                            using (writer.PushSequence())
                            {
                                Extension(writer, Oids.CrlReason, false, w => w.WriteEnumeratedValue(reason));
                            }
                        }
                    }
                }
            }

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                Extension(writer, Oids.CrlNumber, false, w => w.WriteInteger(number));
                Extension(writer, "2.5.29.27", true, w => w.WriteInteger(baseNumber));
            }
        }

        var content = writer.Encode();
        var signed = new AsnWriter(AsnEncodingRules.DER);
        using (signed.PushSequence())
        {
            signed.WriteEncodedValue(content);
            Algorithm(signed);
            signed.WriteBitString(Sign(content, HashAlgorithmName.SHA384));
        }

        return signed.Encode();

        static void Algorithm(AsnWriter writer)
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Oids.EcdsaWithSha384);
            }
        }

        static void Extension(AsnWriter writer, string oid, bool critical, Action<AsnWriter> value)
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
                if (critical)
                {
                    writer.WriteBoolean(true);
                }

                using (writer.PushOctetString())
                {
                    value(writer);
                }
            }
        }
    }

    /// <summary>Signs data made by a test, such as a CRL that .NET would not produce.</summary>
    public byte[] Sign(byte[] data, HashAlgorithmName hash) =>
        _key.SignData(data, hash, DSASignatureFormat.Rfc3279DerSequence);

    public void Dispose()
    {
        _root.Dispose();
        _issuer.Dispose();
        _rootKey.Dispose();
        _key.Dispose();
    }

    /// <summary>Describes the certificate of an authority.</summary>
    private static CertificateRequest AuthorityRequest(string subject, ECDsa key)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request;
    }
}

/// <summary>Records of an authority that only gives the result of a request, chosen by the test.</summary>
internal sealed class AuthorityRecords : IAuthorityReader
{
    public Func<AuthorityRequestId, AuthorityOutcome> Outcome { get; set; } = id => new AuthorityOutcome.Pending(id);

    public Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        throw new NotSupportedException();

    public Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(DateTimeOffset? since, CancellationToken cancellationToken) =>
        throw new NotSupportedException();

    public Task<AuthorityOutcome> ReadAsync(AuthorityRequestId id, CancellationToken cancellationToken) =>
        Task.FromResult(Outcome(id));
}

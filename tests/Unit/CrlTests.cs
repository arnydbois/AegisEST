//===============================================================================================================
// Name        : CrlTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the CRLs.
// Description : Signature, dates, number, scope and unknown extensions, with CRLs made by .NET and by hand.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.CrlTests
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Enrollment;
using AegisEST.Revocation;
using AegisEST.Security;

namespace AegisEST.Tests.Unit;

/// <summary>CRLs: which ones are accepted, and what they say about a certificate.</summary>
public sealed class CrlTests : IDisposable
{
    private const string Address = "http://pki.example.com/ca.crl";

    private readonly Clock _clock = new();
    private readonly LabAuthority _authority;
    private readonly ECDsa _key = World.NewKey();
    private readonly RevocationLists _lists;

    public CrlTests()
    {
        _authority = new(_clock);
        _lists = new(_clock);
    }

    public void Dispose()
    {
        _authority.Dispose();
        _key.Dispose();
    }

    [Fact]
    public void Listed_certificate_is_revoked_and_the_others_are_good()
    {
        var revoked = Issue();
        var good = Issue();
        Assert.Equal(RevocationAnswer.Unknown, Check(good));
        Assert.Null(Update(_authority.Crl(1, revoked)));
        Assert.Equal(RevocationAnswer.Revoked, Check(revoked));
        Assert.Equal(RevocationAnswer.Good, Check(good));
    }

    [Fact]
    public void Expired_crl_no_longer_answers_and_a_new_one_does()
    {
        var certificate = Issue();
        Update(_authority.Crl(1));
        _clock.Now += TimeSpan.FromDays(7) - TimeSpan.FromSeconds(1);
        Assert.Equal(RevocationAnswer.Good, Check(certificate));
        _clock.Now += TimeSpan.FromSeconds(1);
        Assert.Equal(RevocationAnswer.Unknown, Check(certificate));
        Assert.Null(Update(_authority.Crl(2)));
        Assert.Equal(RevocationAnswer.Good, Check(certificate));
    }

    [Fact]
    public void Older_crl_does_not_replace_a_newer_one()
    {
        var revoked = Issue();
        var older = _authority.Crl(9);
        Assert.Null(Update(_authority.Crl(10, revoked)));
        Assert.NotNull(Update(older));
        Assert.Equal(RevocationAnswer.Revoked, Check(revoked));

        // The same file is read again at each refresh.
        Assert.Null(Update(_authority.Crl(10, revoked)));
    }

    [Fact]
    public void Crl_of_another_key_says_nothing_even_with_the_same_name()
    {
        // Same names and dates, other keys, as after the renewal of an authority with a new key.
        using var renewed = new LabAuthority(_clock);
        var certificate = Issue();
        var authorities = _authority.Chain.Concat(renewed.Chain).ToList();
        Assert.Null(_lists.Update(renewed.Crl(5), authorities));
        Assert.Equal(RevocationAnswer.Unknown, Check(certificate));

        // Both lists are kept side by side, each with its own numbers.
        Assert.Null(_lists.Update(_authority.Crl(1, certificate), authorities));
        Assert.Equal(RevocationAnswer.Revoked, Check(certificate));
        Assert.Equal(RevocationAnswer.Good, Check(renewed.Issue(World.Request(_key)).Certificate));
    }

    [Fact]
    public void Crl_of_an_unknown_authority_is_refused()
    {
        using var other = new LabAuthority(_clock);
        Assert.NotNull(Update(other.Crl(1)));
    }

    [Fact]
    public void Altered_crl_is_refused()
    {
        var crl = _authority.Crl(1, Issue());
        for (var i = 0; i < crl.Length; i++)
        {
            var altered = crl.ToArray();
            altered[i] ^= 1;
            Assert.NotNull(Update(altered));
            Assert.NotNull(Update(crl[..i]));
        }

        Assert.NotNull(Update([.. crl, 0]));
        Assert.Null(Update(crl));
    }

    [Fact]
    public void Authority_that_may_not_sign_crls_is_refused()
    {
        using var key = World.NewKey();
        var request = new CertificateRequest("CN=No CRL", key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var authority = request.CreateSelfSigned(_clock.Now, _clock.Now.AddYears(1));
        var crl = new CertificateRevocationListBuilder().Build(
            authority.SubjectName, X509SignatureGenerator.CreateForECDsa(key), 1, _clock.Now.AddDays(1),
            HashAlgorithmName.SHA384,
            X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(
                authority.IssuerName, authority.SerialNumberBytes.Span),
            _clock.Now);
        Assert.NotNull(_lists.Update(crl, [authority.RawData]));
    }

    [Theory]
    [InlineData("SHA256")]
    [InlineData("SHA512")]
    public void Rsa_authority_is_accepted(string hash)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=RSA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var authority = request.CreateSelfSigned(_clock.Now, _clock.Now.AddYears(1));
        var crl = new CertificateRevocationListBuilder().Build(
            authority.SubjectName, X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1), 1,
            _clock.Now.AddDays(1), new(hash),
            X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(
                authority.IssuerName, authority.SerialNumberBytes.Span),
            _clock.Now);
        Assert.Null(_lists.Update(crl, [authority.RawData]));
    }

    [Fact]
    public void Handmade_crl_is_accepted() => Assert.Null(Update(Build()));

    [Theory]
    [InlineData("version 1", "version")]
    [InlineData("no next update", "next update")]
    [InlineData("no number", "number")]
    [InlineData("from the future", "future")]
    [InlineData("already expired", "expired")]
    [InlineData("two algorithms", "algorithms")]
    [InlineData("delta", "critical extension 2.5.29.27")]
    [InlineData("unknown critical extension", "critical extension 1.2.3")]
    [InlineData("repeated extension", "repeated")]
    [InlineData("certificate issuer in an entry", "entry")]
    [InlineData("unknown critical entry extension", "entry")]
    [InlineData("only authorities", "limited")]
    [InlineData("some reasons only", "limited")]
    [InlineData("indirect", "limited")]
    [InlineData("SHA-1", "signature algorithm 1.2.840.10045.4.1")]
    public void Crl_that_cannot_be_used_alone_is_refused(string defect, string reason) =>
        Assert.Contains(reason, Update(Build(defect)), StringComparison.Ordinal);

    [Fact]
    public void Unknown_extension_that_is_not_critical_is_ignored() => Assert.Null(Update(Build("unknown extension")));

    [Fact]
    public void Limited_crl_answers_only_for_its_own_distribution_point()
    {
        Assert.Null(Update(Build("location")));
        Assert.Equal(RevocationAnswer.Unknown, Check(Issue()));
        _authority.CrlAddress = "http://pki.example.com/other.crl";
        Assert.Equal(RevocationAnswer.Unknown, Check(Issue()));
        _authority.CrlAddress = Address;
        Assert.Equal(RevocationAnswer.Good, Check(Issue()));
    }

    private byte[] Issue() => _authority.Issue(World.Request(_key)).Certificate;

    private string? Update(byte[] crl) => _lists.Update(crl, _authority.Chain);

    private RevocationAnswer Check(byte[] der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return _lists.Check(certificate);
    }

    /// <summary>Writes a signed CRL with one chosen particularity.</summary>
    private byte[] Build(string particularity = "")
    {
        bool Is(string name) => particularity == name;
        var algorithm = Is("SHA-1") ? "1.2.840.10045.4.1" : Oids.EcdsaWithSha384;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (!Is("version 1"))
            {
                writer.WriteInteger(1);
            }

            Algorithm(writer, Is("two algorithms") ? Oids.EcdsaWithSha256 : algorithm);
            using (var issuer = X509CertificateLoader.LoadCertificate(_authority.Chain[0]))
            {
                writer.WriteEncodedValue(issuer.SubjectName.RawData);
            }

            writer.WriteUtcTime(_clock.Now.AddMinutes(Is("from the future") ? 3 : -10));
            if (!Is("no next update"))
            {
                writer.WriteUtcTime(_clock.Now.AddMinutes(Is("already expired") ? 0 : 60));
            }

            using (writer.PushSequence())
            using (writer.PushSequence())
            {
                writer.WriteInteger(1234);
                writer.WriteUtcTime(_clock.Now);
                using (writer.PushSequence())
                {
                    Extension(writer, Oids.CrlReason, false, w => w.WriteEnumeratedValue(X509RevocationReason.Superseded));
                    if (Is("certificate issuer in an entry"))
                    {
                        Extension(writer, "2.5.29.29", true, w => w.WriteNull());
                    }

                    if (Is("unknown critical entry extension"))
                    {
                        Extension(writer, "1.2.3", true, w => w.WriteNull());
                    }
                }
            }

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                if (!Is("no number"))
                {
                    Extension(writer, Oids.CrlNumber, false, w => w.WriteInteger(1));
                }

                if (Is("repeated extension"))
                {
                    Extension(writer, Oids.CrlNumber, false, w => w.WriteInteger(1));
                }

                if (Is("delta"))
                {
                    Extension(writer, "2.5.29.27", true, w => w.WriteInteger(1));
                }

                if (Is("unknown critical extension") || Is("unknown extension"))
                {
                    Extension(writer, "1.2.3", Is("unknown critical extension"), w => w.WriteNull());
                }

                Scope(writer, particularity);
            }
        }

        var content = writer.Encode();
        var signed = new AsnWriter(AsnEncodingRules.DER);
        using (signed.PushSequence())
        {
            signed.WriteEncodedValue(content);
            Algorithm(signed, algorithm);
            signed.WriteBitString(_authority.Sign(content, Is("SHA-1") ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA384));
        }

        return signed.Encode();
    }

    private static void Scope(AsnWriter writer, string particularity)
    {
        static Asn1Tag Tag(int number) => new(TagClass.ContextSpecific, number);
        Action<AsnWriter>? content = particularity switch
        {
            "only authorities" => w => w.WriteBoolean(true, Tag(2)),
            "some reasons only" => w => w.WriteBitString([0x40], 6, Tag(3)),
            "indirect" => w => w.WriteBoolean(true, Tag(4)),
            "location" => w =>
            {
                using (w.PushSequence(Tag(0)))
                using (w.PushSequence(Tag(0)))
                {
                    w.WriteCharacterString(UniversalTagNumber.IA5String, Address, Tag(6));
                }

                w.WriteBoolean(true, Tag(1));
            }
            ,
            _ => null,
        };
        if (content is not null)
        {
            Extension(writer, Oids.IssuingDistributionPoint, true, w =>
            {
                using (w.PushSequence())
                {
                    content(w);
                }
            });
        }
    }

    private static void Algorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
        }
    }

    private static void Extension(AsnWriter writer, string oid, bool critical, Action<AsnWriter> value)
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

//===============================================================================================================
// Name        : CertificateRevocationList.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads a CRL.
// Description : Strict reader of RFC 5280, for complete and delta CRLs. A CRL that contains something critical and
//               unknown is refused.
//===============================================================================================================

using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Revocation;

/// <summary>Content of a complete or delta CRL (RFC 5280, section 5).</summary>
/// <remarks>
/// A list that this code does not fully understand is refused: ignoring part of it could make a revoked certificate look
/// good.
/// </remarks>
internal sealed class CertificateRevocationList
{
    /// <summary>Tag of the extensions, at the end of the content.</summary>
    private static readonly Asn1Tag Extensions = new(TagClass.ContextSpecific, 0, isConstructed: true);

    // A CRL can have a very large number of entries: looking one up must stay immediate.
    private readonly HashSet<string> _serials = [];
    private readonly HashSet<string> _removed = [];

    private CertificateRevocationList(SignedStructure signed) => Signed = signed;

    /// <summary>The CRL as it was signed, to verify its signature.</summary>
    public SignedStructure Signed { get; }

    /// <summary>Encoded name of the authority.</summary>
    public ReadOnlyMemory<byte> Issuer { get; private set; }

    /// <summary>Number that grows with each CRL of the authority. It has up to 20 bytes.</summary>
    public BigInteger Number { get; private set; }

    /// <summary>
    /// Number of the oldest complete CRL that a delta CRL completes, or <see langword="null"/> for a complete CRL.
    /// </summary>
    public BigInteger? BaseNumber { get; private set; }

    /// <summary>Date on which the authority made it.</summary>
    public DateTimeOffset ThisUpdate { get; private set; }

    /// <summary>Latest date of the next one. After it, this one is no longer used.</summary>
    public DateTimeOffset NextUpdate { get; private set; }

    /// <summary>
    /// Distribution points the list is limited to, or <see langword="null"/> if it covers every certificate of its
    /// authority.
    /// </summary>
    public IReadOnlyList<string>? Locations { get; private set; }

    /// <summary>Reads a CRL, complete or not as the caller expects: one can never pass for the other.</summary>
    /// <exception cref="InvalidDataException">The list cannot be used. The message gives the reason.</exception>
    public static CertificateRevocationList Read(byte[] der, bool delta = false)
    {
        try
        {
            var signed = SignedStructure.Read(der);
            if (SignedStructure.FindHash(signed.Algorithm) is null)
            {
                throw new InvalidDataException($"Its signature algorithm {signed.Algorithm} is not accepted.");
            }

            var list = new CertificateRevocationList(signed);
            var content = new AsnReader(signed.Content, AsnEncodingRules.DER);
            list.ReadContent(content.ReadSequence());
            content.ThrowIfNotEmpty();
            if ((list.BaseNumber is not null) != delta)
            {
                throw new InvalidDataException(
                    delta ? "It is a complete CRL, not a delta CRL." : "It is a delta CRL, not a complete one.");
            }

            // Such an entry only makes sense in a delta CRL. Ignored here, it could hide a revoked certificate.
            return delta || list._removed.Count == 0 ? list
                : throw new InvalidDataException("An entry is removed from a complete CRL.");
        }
        catch (AsnContentException e)
        {
            throw new InvalidDataException("It is not a valid CRL.", e);
        }
    }

    /// <summary>Tells whether a serial number is in the list, for any reason, including a temporary hold.</summary>
    public bool Contains(ReadOnlySpan<byte> serial) => _serials.Contains(Normalize(serial));

    /// <summary>
    /// Tells whether a delta CRL takes a serial number off the complete one, at the end of a temporary hold.
    /// </summary>
    public bool Removes(ReadOnlySpan<byte> serial) => _removed.Contains(Normalize(serial));

    /// <summary>Writes a serial number without its leading zeros, which depend on the encoding.</summary>
    private static string Normalize(ReadOnlySpan<byte> serial) => Convert.ToHexString(serial.TrimStart((byte)0));

    /// <summary>
    /// Reads a date, in one of the two forms of the standard: two digits for the year until 2049, four after.
    /// </summary>
    private static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    /// <summary>Reads a list of extensions. A repeated one would be ambiguous, so it is refused.</summary>
    private static IEnumerable<(string Oid, bool Critical, byte[] Value)> ReadExtensions(AsnReader extensions)
    {
        var seen = new HashSet<string>();
        while (extensions.HasData)
        {
            var extension = extensions.ReadSequence();
            var oid = extension.ReadObjectIdentifier();
            var critical = extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();
            var value = extension.ReadOctetString();
            extension.ThrowIfNotEmpty();
            if (!seen.Add(oid))
            {
                throw new InvalidDataException("It has a repeated extension.");
            }

            yield return (oid, critical, value);
        }
    }

    /// <summary>Reads the signed part, in the order of the standard (RFC 5280, section 5.1).</summary>
    private void ReadContent(AsnReader content)
    {
        // The version 2 is written as 1. The version 1 has no extensions, so it cannot say what it covers.
        if (!content.PeekTag().HasSameClassAndValue(Asn1Tag.Integer) || content.ReadInteger() != 1)
        {
            throw new InvalidDataException("Its version is not 2.");
        }

        // Written twice, inside and outside the signed part. Both must be the same (RFC 5280, section 5.1.1.2).
        if (SignedStructure.ReadAlgorithm(content) != Signed.Algorithm)
        {
            throw new InvalidDataException("It names two different signature algorithms.");
        }

        Issuer = content.ReadEncodedValue();
        ThisUpdate = ReadTime(content);

        // 23 is UTCTime and 24 is GeneralizedTime. Without a next update, a CRL would never expire.
        if (!content.HasData || content.PeekTag() is not { TagClass: TagClass.Universal, TagValue: 23 or 24 })
        {
            throw new InvalidDataException("It has no next update date.");
        }

        NextUpdate = ReadTime(content);

        // The list is absent, and not empty, when nothing is revoked.
        if (content.HasData && content.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            ReadEntries(content.ReadSequence());
        }

        if (!content.HasData)
        {
            throw new InvalidDataException("It has no number.");
        }

        var extensions = content.ReadSequence(Extensions);
        ReadListExtensions(extensions.ReadSequence());
        extensions.ThrowIfNotEmpty();
        content.ThrowIfNotEmpty();
    }

    /// <summary>Reads the revoked certificates.</summary>
    private void ReadEntries(AsnReader entries)
    {
        while (entries.HasData)
        {
            var entry = entries.ReadSequence();
            var serial = Normalize(entry.ReadIntegerBytes().Span);
            var removed = false;
            ReadTime(entry);
            if (entry.HasData)
            {
                foreach (var (oid, critical, value) in ReadExtensions(entry.ReadSequence()))
                {
                    // The date does not matter here, and only one reason does. Another critical extension could change the meaning
                    // of the entry, such as the name of another authority in an indirect CRL.
                    if (critical && oid is not (Oids.CrlReason or Oids.InvalidityDate))
                    {
                        throw new InvalidDataException($"An entry has the unsupported critical extension {oid}.");
                    }

                    removed |= oid == Oids.CrlReason && ReadReason(value) == X509RevocationReason.RemoveFromCrl;
                }
            }

            (removed ? _removed : _serials).Add(serial);
            entry.ThrowIfNotEmpty();
        }
    }

    /// <summary>Reads the reason of a revocation (RFC 5280, section 5.3.1).</summary>
    private static X509RevocationReason ReadReason(byte[] value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var reason = reader.ReadEnumeratedValue<X509RevocationReason>();
        reader.ThrowIfNotEmpty();
        return reason;
    }

    /// <summary>Reads an extension that only holds a number.</summary>
    private static BigInteger ReadNumber(byte[] value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var number = reader.ReadInteger();
        reader.ThrowIfNotEmpty();
        return number;
    }

    /// <summary>Reads the extensions of the CRL itself: its number, and what it covers.</summary>
    private void ReadListExtensions(AsnReader extensions)
    {
        BigInteger? number = null;
        foreach (var (oid, critical, value) in ReadExtensions(extensions))
        {
            switch (oid)
            {
                case Oids.CrlNumber:
                    number = ReadNumber(value);
                    break;
                case Oids.DeltaCrlIndicator:
                    BaseNumber = ReadNumber(value);
                    break;
                case Oids.IssuingDistributionPoint:
                    Locations = ReadScope(value);
                    break;
                case Oids.AuthorityKeyIdentifier:
                    // The signature itself tells which key was used.
                    break;
                default:
                    if (critical)
                    {
                        throw new InvalidDataException($"It has the unsupported critical extension {oid}.");
                    }

                    break;
            }
        }

        Number = number ?? throw new InvalidDataException("It has no number.");
    }

    /// <summary>Reads what the CRL is limited to (RFC 5280, section 5.2.5).</summary>
    private static List<string>? ReadScope(byte[] value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var scope = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        List<string>? locations = null;
        while (scope.HasData)
        {
            var tag = scope.PeekTag();
            switch (tag)
            {
                case { TagClass: TagClass.ContextSpecific, TagValue: 0 }:
                    var point = scope.ReadSequence(tag);
                    locations = DistributionPoints.ReadName(point);
                    point.ThrowIfNotEmpty();
                    break;
                case { TagClass: TagClass.ContextSpecific, TagValue: 1 }:
                    // Limited to certificates that are not authorities: those of devices are included.
                    scope.ReadBoolean(tag);
                    break;
                default:
                    throw new InvalidDataException("It is limited to authorities or to some reasons, or is indirect.");
            }
        }

        return locations;
    }
}

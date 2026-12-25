using System.Formats.Asn1;
using System.Numerics;
using AegisEST.Security;

namespace AegisEST.Revocation;

/// <summary>Content of a complete CRL (RFC 5280, section 5).</summary>
/// <remarks>
/// A list that this code does not fully understand is refused: ignoring part of it could make a revoked certificate look
/// good.
/// </remarks>
internal sealed class CertificateRevocationList
{
    private static readonly Asn1Tag Extensions = new(TagClass.ContextSpecific, 0, isConstructed: true);

    private readonly HashSet<string> _serials = [];

    private CertificateRevocationList(SignedStructure signed) => Signed = signed;

    public SignedStructure Signed { get; }

    /// <summary>Encoded name of the authority.</summary>
    public ReadOnlyMemory<byte> Issuer { get; private set; }

    public BigInteger Number { get; private set; }

    public DateTimeOffset ThisUpdate { get; private set; }

    public DateTimeOffset NextUpdate { get; private set; }

    /// <summary>
    /// Distribution points the list is limited to, or <see langword="null"/> if it covers every certificate of its
    /// authority.
    /// </summary>
    public IReadOnlyList<string>? Locations { get; private set; }

    /// <exception cref="InvalidDataException">The list cannot be used. The message gives the reason.</exception>
    public static CertificateRevocationList Read(byte[] der)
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
            return list;
        }
        catch (AsnContentException e)
        {
            throw new InvalidDataException("It is not a valid CRL.", e);
        }
    }

    /// <summary>Tells whether a serial number is in the list, for any reason, including a temporary hold.</summary>
    public bool Contains(ReadOnlySpan<byte> serial) => _serials.Contains(Normalize(serial));

    private static string Normalize(ReadOnlySpan<byte> serial) => Convert.ToHexString(serial.TrimStart((byte)0));

    private static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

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

    private void ReadContent(AsnReader content)
    {
        if (!content.PeekTag().HasSameClassAndValue(Asn1Tag.Integer) || content.ReadInteger() != 1)
        {
            throw new InvalidDataException("Its version is not 2.");
        }

        if (SignedStructure.ReadAlgorithm(content) != Signed.Algorithm)
        {
            throw new InvalidDataException("It names two different signature algorithms.");
        }

        Issuer = content.ReadEncodedValue();
        ThisUpdate = ReadTime(content);
        if (!content.HasData || content.PeekTag() is not { TagClass: TagClass.Universal, TagValue: 23 or 24 })
        {
            throw new InvalidDataException("It has no next update date.");
        }

        NextUpdate = ReadTime(content);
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

    private void ReadEntries(AsnReader entries)
    {
        while (entries.HasData)
        {
            var entry = entries.ReadSequence();
            _serials.Add(Normalize(entry.ReadIntegerBytes().Span));
            ReadTime(entry);
            if (entry.HasData)
            {
                foreach (var (oid, critical, _) in ReadExtensions(entry.ReadSequence()))
                {
                    if (critical && oid is not (Oids.CrlReason or Oids.InvalidityDate))
                    {
                        throw new InvalidDataException($"An entry has the unsupported critical extension {oid}.");
                    }
                }
            }

            entry.ThrowIfNotEmpty();
        }
    }

    private void ReadListExtensions(AsnReader extensions)
    {
        BigInteger? number = null;
        foreach (var (oid, critical, value) in ReadExtensions(extensions))
        {
            switch (oid)
            {
                case Oids.CrlNumber:
                    var reader = new AsnReader(value, AsnEncodingRules.DER);
                    number = reader.ReadInteger();
                    reader.ThrowIfNotEmpty();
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
                        // Includes the delta CRL indicator (2.5.29.27): a delta CRL is not complete.
                        throw new InvalidDataException($"It has the unsupported critical extension {oid}.");
                    }

                    break;
            }
        }

        Number = number ?? throw new InvalidDataException("It has no number.");
    }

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

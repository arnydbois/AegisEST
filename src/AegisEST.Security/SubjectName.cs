//===============================================================================================================
// Name        : SubjectName.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads and compares the names of certificates.
// Description : Two names are equal if they have the same values in the same order, even when their texts are
//               encoded differently.
//===============================================================================================================

using System.Formats.Asn1;

namespace AegisEST.Security;

/// <summary>Reads and compares distinguished names and subject alternative names.</summary>
public static class SubjectName
{
    /// <summary>Types of text that a name can use. The same text can be written with any of them.</summary>
    private static readonly UniversalTagNumber[] TextTags =
    [
        UniversalTagNumber.UTF8String, UniversalTagNumber.PrintableString, UniversalTagNumber.IA5String,
        UniversalTagNumber.T61String, UniversalTagNumber.BMPString,
    ];

    /// <summary>
    /// Compares two distinguished names by value. The same text may be encoded with different string types,
    /// because an authority can re-encode the names it signs. Case, spaces and order are significant.
    /// </summary>
    public static bool AreEqual(byte[] left, byte[] right) =>
        Read(left).SequenceEqual(Read(right), StringComparer.Ordinal);

    /// <summary>Compares two lists of alternative names, given as DER encoded GeneralName values.</summary>
    public static bool AreEqual(IReadOnlyList<byte[]> left, IReadOnlyList<byte[]> right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        return left.Count == right.Count && left.Zip(right).All(p => p.First.AsSpan().SequenceEqual(p.Second));
    }

    /// <summary>Reads the content of a subject alternative name extension.</summary>
    public static IReadOnlyList<byte[]> ReadAlternativeNames(byte[] extensionValue)
    {
        var reader = new AsnReader(extensionValue, AsnEncodingRules.DER);
        var names = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var result = new List<byte[]>();
        while (names.HasData)
        {
            result.Add(names.ReadEncodedValue().ToArray());
        }

        return result.Count > 0 ? result : throw new AsnContentException();
    }

    /// <summary>Reads the common names of a distinguished name. It can have several, or none.</summary>
    /// <returns>The names, with <see langword="null"/> for one that is not text.</returns>
    public static IReadOnlyList<string?> ReadCommonNames(byte[] encodedName)
    {
        var name = new AsnReader(encodedName, AsnEncodingRules.DER).ReadSequence();
        var result = new List<string?>();
        while (name.HasData)
        {
            var set = name.ReadSetOf();
            while (set.HasData)
            {
                var pair = set.ReadSequence();
                if (pair.ReadObjectIdentifier() == Oids.CommonName)
                {
                    result.Add(ReadText(pair));
                }
            }
        }

        return result;
    }

    /// <summary>Converts a name to one comparable string for each relative distinguished name.</summary>
    internal static List<string> Read(byte[] encodedName)
    {
        var reader = new AsnReader(encodedName, AsnEncodingRules.DER);
        var name = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var result = new List<string>();
        while (name.HasData)
        {
            var parts = new List<string>();
            var set = name.ReadSetOf();
            while (set.HasData)
            {
                var pair = set.ReadSequence();
                var type = pair.ReadObjectIdentifier();
                var raw = pair.PeekEncodedValue();
                var text = ReadText(pair);

                // The length prefix prevents two different names from giving the same string.
                var value = text is null ? "#" + Convert.ToHexString(raw.Span) : "=" + text;
                if (text is null)
                {
                    pair.ReadEncodedValue();
                }

                pair.ThrowIfNotEmpty();
                parts.Add($"{type}:{value.Length}:{value}");
            }

            if (parts.Count == 0)
            {
                throw new AsnContentException();
            }

            // Inside one element of a name, the order of the values means nothing. Between elements, it does.
            parts.Sort(StringComparer.Ordinal);
            result.Add(string.Concat(parts));
        }

        return result;
    }

    /// <summary>Reads a text value, or returns <see langword="null"/> without moving if it is not text.</summary>
    internal static string? ReadText(AsnReader reader)
    {
        var tag = reader.PeekTag();
        if (tag.TagClass != TagClass.Universal || !TextTags.Contains((UniversalTagNumber)tag.TagValue))
        {
            return null;
        }

        return reader.ReadCharacterString((UniversalTagNumber)tag.TagValue);
    }
}

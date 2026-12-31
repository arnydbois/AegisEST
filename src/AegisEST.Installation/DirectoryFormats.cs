//===============================================================================================================
// Name        : DirectoryFormats.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Binary values of Active Directory.
// Description : Address of a DNS record (MS-DNSP), and list of the computers that may use a gMSA (MS-DTYP). The
//               .NET classes for the second one only run on Windows, where no test has a domain.
//===============================================================================================================

using System.Buffers.Binary;
using System.Net;

namespace AegisEST.Installation;

/// <summary>Reads and writes the values that the directory keeps in binary form.</summary>
internal static class DirectoryFormats
{
    private const int HeaderLength = 20;
    private const int ListHeaderLength = 8;
    private const int EntryHeaderLength = 8;
    private const ushort AddressType = 1;
    private const ushort AuthorityType = 6;

    /// <summary>S-1-5-32-544, the administrators of the domain controllers.</summary>
    private static readonly byte[] Administrators = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    /// <summary>Writes a DNS record that never expires, for an IPv4 address.</summary>
    /// <param name="address">Address.</param>
    /// <param name="serial">Serial number of the zone.</param>
    public static byte[] AddressRecord(IPAddress address, uint serial)
    {
        const byte version = 5;
        const byte zoneRank = 0xF0;
        const uint secondsToLive = 3600;
        var record = new byte[28];
        BinaryPrimitives.WriteUInt16LittleEndian(record, 4);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(2), AddressType);
        record[4] = version;
        record[5] = zoneRank;
        BinaryPrimitives.WriteUInt32LittleEndian(record.AsSpan(8), serial);

        // The only number of this header that is written the other way round.
        BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(12), secondsToLive);
        address.GetAddressBytes().CopyTo(record, 24);
        return record;
    }

    /// <summary>Reads the address of a DNS record, or gives <see langword="null"/> for a record of another type.</summary>
    public static IPAddress? ReadAddress(byte[] record) =>
        record.Length == 28 && BinaryPrimitives.ReadUInt16LittleEndian(record.AsSpan(2)) == AddressType ? new(record.AsSpan(24)) : null;

    /// <summary>Reads the serial number of a zone in its SOA record, or gives <see langword="null"/> for another record.</summary>
    public static uint? ReadSerial(byte[] record) =>
        record.Length >= 28 && BinaryPrimitives.ReadUInt16LittleEndian(record.AsSpan(2)) == AuthorityType
            ? BinaryPrimitives.ReadUInt32BigEndian(record.AsSpan(24)) : null;

    /// <summary>Whether a list of rights lets one of these identities in.</summary>
    /// <param name="descriptor">Security descriptor.</param>
    /// <param name="identities">Identifiers of an account and of its groups.</param>
    public static bool Allows(byte[] descriptor, IReadOnlyCollection<byte[]> identities)
    {
        var matching = Entries(descriptor)
            .Where(e => e[0] is 0 or 1 && identities.Any(i => e.AsSpan(EntryHeaderLength).SequenceEqual(i))).ToList();
        return matching.Exists(e => e[0] == 0) && !matching.Exists(e => e[0] == 1);
    }

    /// <summary>Adds an identity to a list of rights, or creates the list.</summary>
    /// <param name="descriptor">Current security descriptor, or <see langword="null"/>.</param>
    /// <param name="identity">Identifier of the computer.</param>
    public static byte[] Allow(byte[]? descriptor, byte[] identity)
    {
        const int everyRight = 0xF01FF;
        const ushort selfRelativeWithList = 0x8004;
        var entry = new byte[EntryHeaderLength + identity.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(2), (ushort)entry.Length);
        BinaryPrimitives.WriteInt32LittleEndian(entry.AsSpan(4), everyRight);
        identity.CopyTo(entry, EntryHeaderLength);
        List<byte[]> entries = [.. descriptor is null ? [] : Entries(descriptor), entry];

        var listLength = ListHeaderLength + entries.Sum(e => e.Length);
        var result = new byte[HeaderLength + Administrators.Length + listLength];
        result[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2), selfRelativeWithList);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(4), HeaderLength);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(16), HeaderLength + Administrators.Length);
        Administrators.CopyTo(result, HeaderLength);

        var list = result.AsSpan(HeaderLength + Administrators.Length);
        list[0] = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(list[2..], (ushort)listLength);
        BinaryPrimitives.WriteUInt16LittleEndian(list[4..], (ushort)entries.Count);
        var place = ListHeaderLength;
        foreach (var one in entries)
        {
            one.CopyTo(list[place..]);
            place += one.Length;
        }

        return result;
    }

    /// <summary>Reads the entries of the list of rights.</summary>
    private static List<byte[]> Entries(byte[] descriptor)
    {
        var entries = new List<byte[]>();
        var start = BinaryPrimitives.ReadInt32LittleEndian(descriptor.AsSpan(16));
        if (start == 0)
        {
            return entries;
        }

        var list = descriptor.AsSpan(start);
        var place = ListHeaderLength;
        for (var i = BinaryPrimitives.ReadUInt16LittleEndian(list[4..]); i > 0; i--)
        {
            var length = BinaryPrimitives.ReadUInt16LittleEndian(list[(place + 2)..]);
            entries.Add(list.Slice(place, length).ToArray());
            place += length;
        }

        return entries;
    }
}

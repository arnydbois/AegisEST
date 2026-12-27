//===============================================================================================================
// Name        : DistributionPoints.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the addresses of the CRLs in a certificate.
// Description : Used to know whether a CRL that is limited to some addresses covers a certificate.
//===============================================================================================================

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Revocation;

/// <summary>Reads CRL distribution points (RFC 5280, sections 4.2.1.13 and 5.2.5).</summary>
internal static class DistributionPoints
{
    /// <summary>Addresses written in a certificate. Other forms of names are left out.</summary>
    public static IReadOnlyList<string> Read(X509Certificate2 certificate)
    {
        var addresses = new List<string>();
        try
        {
            foreach (var extension in certificate.Extensions.Where(e => e.Oid?.Value == Oids.CrlDistributionPoints))
            {
                var points = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
                while (points.HasData)
                {
                    var point = points.ReadSequence();
                    if (point.HasData && point.PeekTag() is { TagClass: TagClass.ContextSpecific, TagValue: 0 } tag)
                    {
                        addresses.AddRange(ReadName(point.ReadSequence(tag)));
                    }
                }
            }
        }

        // Without an address, no limited CRL matches: the answer will be "unknown", never "good".
        catch (AsnContentException)
        {
            return [];
        }

        return addresses;
    }

    /// <summary>Reads the addresses of a DistributionPointName.</summary>
    /// <exception cref="AsnContentException">The name is not valid.</exception>
    public static List<string> ReadName(AsnReader reader)
    {
        var addresses = new List<string>();
        var tag = reader.PeekTag();
        if (tag is not { TagClass: TagClass.ContextSpecific, TagValue: 0 })
        {
            // Name relative to the authority. It never matches, so nothing is concluded from it.
            reader.ReadEncodedValue();
            return addresses;
        }

        var names = reader.ReadSequence(tag);
        while (names.HasData)
        {
            var name = names.PeekTag();
            if (name is { TagClass: TagClass.ContextSpecific, TagValue: 6 })
            {
                addresses.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, name));
            }
            else
            {
                names.ReadEncodedValue();
            }
        }

        return addresses;
    }
}

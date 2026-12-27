//===============================================================================================================
// Name        : CsrAttributes.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Writes what the server expects in a request.
// Description : Answer of csrattrs, as corrected by RFC 8951 and RFC 9908.
//===============================================================================================================

using System.Formats.Asn1;

namespace AegisEST.Protocol;

/// <summary>
/// Builds the <c>CsrAttrs</c> structure returned by <c>/csrattrs</c> (RFC 7030 section 4.5.2, replaced by
/// RFC 8951 section 4). Items keep the order in which they are added.
/// </summary>
public sealed class CsrAttributes
{
    // Attributes that have a rule of their own.
    private const string ChallengePassword = "1.2.840.113549.1.9.7";
    private const string ExtensionRequest = "1.2.840.113549.1.9.14";
    private const string EcPublicKey = "1.2.840.10045.2.1";

    // Without values, an item is a simple object identifier. With values, it is an attribute.
    private readonly List<(string Oid, string[]? Values)> _items = [];

    /// <summary>Asks the client to include the channel binding value.</summary>
    public CsrAttributes RequireChannelBinding() => AddOid(ChallengePassword);

    /// <summary>Asks for an elliptic curve key on the given curve.</summary>
    public CsrAttributes RequireCurve(string curveOid) => AddAttribute(EcPublicKey, curveOid);

    /// <summary>Asks for extensions. RFC 9908 section 3.2 allows this attribute once, with exactly one value.</summary>
    public CsrAttributes RequestExtension(string extensionOid) => AddAttribute(ExtensionRequest, extensionOid);

    /// <summary>Adds an object identifier, such as a signature algorithm.</summary>
    public CsrAttributes AddOid(string oid)
    {
        ArgumentException.ThrowIfNullOrEmpty(oid);
        _items.Add((oid, null));
        return this;
    }

    /// <summary>Adds an attribute whose values are object identifiers.</summary>
    public CsrAttributes AddAttribute(string oid, params string[] valueOids)
    {
        ArgumentException.ThrowIfNullOrEmpty(oid);
        ArgumentNullException.ThrowIfNull(valueOids);
        if (valueOids.Length == 0)
        {
            throw new ArgumentException("An attribute has at least one value.", nameof(valueOids));
        }

        if (oid == ExtensionRequest && (valueOids.Length != 1 || _items.Any(i => i.Oid == ExtensionRequest)))
        {
            throw new InvalidOperationException("Only one extension request attribute with one value is allowed.");
        }

        _items.Add((oid, valueOids));
        return this;
    }

    /// <summary>Encodes the structure in DER.</summary>
    public byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var (oid, values) in _items)
            {
                if (values is null)
                {
                    writer.WriteObjectIdentifier(oid);
                    continue;
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                    using (writer.PushSetOf())
                    {
                        foreach (var value in values)
                        {
                            writer.WriteObjectIdentifier(value);
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }
}

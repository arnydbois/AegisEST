using System.Formats.Asn1;

namespace AegisEST.Protocol;

/// <summary>
/// Encodes a "certs-only" CMC Simple PKI Response: a CMS SignedData structure without content or signature
/// (RFC 5272 section 4.1), used by <c>/cacerts</c>, <c>/simpleenroll</c> and <c>/simplereenroll</c>.
/// </summary>
public static class CertsOnlyMessage
{
    private const string SignedData = "1.2.840.113549.1.7.2";
    private const string Data = "1.2.840.113549.1.7.1";
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    /// <summary>Encodes the certificates, given in DER form. At least one is required.</summary>
    public static byte[] Encode(IReadOnlyCollection<byte[]> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        if (certificates.Count == 0)
        {
            throw new ArgumentException("At least one certificate is required.", nameof(certificates));
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedData);
            using (writer.PushSequence(Context0))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                    // No digest algorithm: nothing is signed.
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(Data);
                }

                using (writer.PushSetOf(Context0))
                {
                    foreach (var certificate in certificates)
                    {
                        writer.WriteEncodedValue(certificate);
                    }
                }

                using (writer.PushSetOf())
                {
                    // No signer.
                }
            }
        }

        return writer.Encode();
    }
}

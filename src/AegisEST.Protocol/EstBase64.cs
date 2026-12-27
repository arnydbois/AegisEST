//===============================================================================================================
// Name        : EstBase64.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Base64 of the EST messages.
// Description : Accepts line breaks and spaces as the clients send them, and refuses everything else.
//===============================================================================================================

using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;

namespace AegisEST.Protocol;

/// <summary>Base64 encoding of EST message bodies (RFC 7030, updated by RFC 8951 section 3).</summary>
public static class EstBase64
{
    /// <summary>Encodes a DER message without white space, as RFC 8951 allows.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> der)
    {
        var output = new byte[Base64.GetMaxEncodedToUtf8Length(der.Length)];
        Base64.EncodeToUtf8(der, output, out _, out _);
        return output;
    }

    /// <summary>
    /// Decodes a body. Spaces, tabs and line breaks are ignored; anything else outside the alphabet is refused.
    /// The caller limits the size of <paramref name="body"/> before calling this method.
    /// </summary>
    public static bool TryDecode(ReadOnlySpan<byte> body, [NotNullWhen(true)] out byte[]? der)
    {
        der = null;
        var buffer = new byte[Base64.GetMaxDecodedFromUtf8Length(body.Length)];

        // The Content-Transfer-Encoding header is not needed: RFC 8951 says to ignore it.
        var status = Base64.DecodeFromUtf8(body, buffer, out _, out var written);
        if (status != OperationStatus.Done || written == 0)
        {
            return false;
        }

        der = buffer[..written];
        return true;
    }
}

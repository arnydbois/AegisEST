//===============================================================================================================
// Name        : ChannelBinding.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Links a request to its TLS connection.
// Description : Compares the value that the client wrote in its request with the one of the connection (RFC
//               7030, section 3.5), so that a request cannot be sent again by someone else.
//===============================================================================================================

using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace AegisEST.Security;

/// <summary>Result of the channel binding check.</summary>
public enum ChannelBindingResult
{
    /// <summary>The value matches the TLS connection.</summary>
    Verified,

    /// <summary>No value was sent, and the profile does not require one.</summary>
    NotProvided,

    /// <summary>No value was sent although the profile requires one.</summary>
    Missing,

    /// <summary>The value does not match the TLS connection.</summary>
    Mismatch,

    /// <summary>A value was sent on a connection where <c>tls-unique</c> is not defined or not available.</summary>
    NotVerifiable,
}

/// <summary>Links a request to its TLS connection (RFC 7030 section 3.5).</summary>
public static class ChannelBinding
{
    /// <summary>
    /// Checks the value sent in the request against the <c>tls-unique</c> value of the connection.
    /// Only <see cref="ChannelBindingResult.Verified"/> and <see cref="ChannelBindingResult.NotProvided"/>
    /// allow the request to continue.
    /// </summary>
    public static ChannelBindingResult Check(
        SslProtocols protocol, ReadOnlySpan<byte> tlsUnique, string? sent, bool required)
    {
        if (sent is null)
        {
            return required ? ChannelBindingResult.Missing : ChannelBindingResult.NotProvided;
        }

        // tls-unique is not defined for TLS 1.3 (RFC 9266 section 3).
        if (protocol != SslProtocols.Tls12 || tlsUnique.IsEmpty)
        {
            return ChannelBindingResult.NotVerifiable;
        }

        // The client writes the value in base64 in its request (RFC 7030, section 3.5).
        var expected = Encoding.UTF8.GetBytes(Convert.ToBase64String(tlsUnique));
        return CryptographicOperations.FixedTimeEquals(expected, Encoding.UTF8.GetBytes(sent))
            ? ChannelBindingResult.Verified
            : ChannelBindingResult.Mismatch;
    }
}

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;

namespace AegisEST.Gateway;

/// <summary>Reads the <c>tls-unique</c> value of a connection.</summary>
public static class TlsUnique
{
    // The platform returns a SEC_CHANNEL_BINDINGS structure followed by "tls-unique:" and the value, on every system.
    private const int LengthOffset = 24;
    private const int HeaderSize = 32;

    private static ReadOnlySpan<byte> Prefix => "tls-unique:"u8;

    /// <summary>Returns the raw value, or an empty array if the platform does not give one.</summary>
    public static byte[] Read(ChannelBinding? binding)
    {
        if (binding is null || binding.IsInvalid || binding.Size < HeaderSize)
        {
            return [];
        }

        var content = new byte[binding.Size];
        Marshal.Copy(binding.DangerousGetHandle(), content, 0, content.Length);
        GC.KeepAlive(binding);
        var header = content.AsSpan(LengthOffset);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        var offset = BinaryPrimitives.ReadInt32LittleEndian(header[sizeof(int)..]);
        if (length < 0 || offset < HeaderSize || offset > content.Length - length)
        {
            return [];
        }

        var data = content.AsSpan(offset, length);
        return data.StartsWith(Prefix) ? data[Prefix.Length..].ToArray() : [];
    }
}

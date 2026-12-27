//===============================================================================================================
// Name        : EnrollmentCode.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Single-use code for a first enrollment.
// Description : Creates a random code of 128 bits and recognizes it. Only its hash is stored.
//===============================================================================================================

using System.Security.Cryptography;
using System.Text;

namespace AegisEST.Enrollment;

/// <summary>Stored state of a code. Expiry is computed from the date.</summary>
public enum EnrollmentCodeState
{
    /// <summary>Can be used.</summary>
    Open,

    /// <summary>Being used by a request, for one public key.</summary>
    Reserved,

    /// <summary>A certificate was released.</summary>
    Consumed,

    /// <summary>Cancelled by an operator, or replaced by a newer code.</summary>
    Cancelled,
}

/// <summary>A single-use code that opens enrollment for one device and one profile. Its text is not stored.</summary>
/// <param name="Id">Identifier.</param>
/// <param name="DeviceId">Device.</param>
/// <param name="Profile">Name of the profile.</param>
/// <param name="Hash">SHA-256 hash of the text. A slow hash is not needed for 128 random bits.</param>
/// <param name="ExpiresAt">End of validity.</param>
public sealed record EnrollmentCode(Guid Id, Guid DeviceId, string Profile, byte[] Hash, DateTimeOffset ExpiresAt)
{
    /// <summary>State.</summary>
    public EnrollmentCodeState State { get; init; }

    /// <summary>Hash of the public key that reserved or consumed the code.</summary>
    public string? PublicKeyHash { get; init; }

    /// <summary>Creates a code. The text is shown once and must not be stored.</summary>
    public static (EnrollmentCode Code, string Text) Create(Guid deviceId, string profile, DateTimeOffset expiresAt)
    {
        // 16 random bytes: 128 bits, written with digits and letters that every device accepts in a password.
        var text = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        return (new(Guid.NewGuid(), deviceId, profile, ComputeHash(text), expiresAt), text);
    }

    /// <summary>Tells whether a text is that of this code, in constant time.</summary>
    public bool Matches(string text) => CryptographicOperations.FixedTimeEquals(Hash, ComputeHash(text));

    /// <summary>Computes the hash that is stored instead of the text.</summary>
    private static byte[] ComputeHash(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));
}

//===============================================================================================================
// Name        : DomainLimit.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Limits the names of the devices to the domains of a profile.
// Description : Used when an authorization is saved, and again for each request: an operator cannot have a
//               certificate issued for a server that belongs to someone else.
//===============================================================================================================

using System.Formats.Asn1;
using System.Net;
using System.Text.RegularExpressions;
using AegisEST.Security;

namespace AegisEST.Inventory;

/// <summary>Domains to which names must belong.</summary>
public static partial class DomainLimit
{
    private static readonly Asn1Tag DnsNameTag = new(TagClass.ContextSpecific, 2);

    /// <summary>Tells whether a text can be used as a domain, such as <c>switches.example.com</c>.</summary>
    public static bool IsDomain(string? text) => text is { Length: <= 253 } && HostName().IsMatch(text);

    /// <summary>
    /// Finds a name that does not belong to the domains of a profile. A name belongs to a domain when it is below it:
    /// the domain itself is refused, because it is often the name of a server or of a directory.
    /// </summary>
    /// <remarks>
    /// IP addresses are not limited, nor is a common name without a dot, which is the name of a device and not its
    /// address.
    /// </remarks>
    /// <param name="profile">Profile.</param>
    /// <param name="subjects">Encoded subjects.</param>
    /// <param name="alternativeNames">Encoded alternative names.</param>
    /// <returns>The first name refused, or <see langword="null"/>.</returns>
    public static string? FindRefusedName(
        CertificateProfile profile, IEnumerable<byte[]> subjects, IEnumerable<byte[]> alternativeNames)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.DnsDomains.Count == 0)
        {
            return null;
        }

        // Some programs still read the name of a server in the subject.
        var addresses = subjects.SelectMany(SubjectName.ReadCommonNames).Select(n => n ?? "(not a text).")
            .Where(n => n.Any(IsDot) && !IPAddress.TryParse(n, out _));
        var names = alternativeNames.Select(n => new AsnReader(n, AsnEncodingRules.DER))
            .Where(n => n.PeekTag() == DnsNameTag)
            .Select(n => n.ReadCharacterString(UniversalTagNumber.IA5String, DnsNameTag));
        return addresses.Concat(names).FirstOrDefault(n => !IsDomain(n)
            || !profile.DnsDomains.Any(d => n.EndsWith($".{d}", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>Recognizes a dot, and the other characters that international names accept in its place (RFC 3490).</summary>
    private static bool IsDot(char c) => c is '.' or '\u3002' or '\uff0e' or '\uff61';

    // Labels of letters, digits, hyphens and underscores, separated by single dots.
    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();
}

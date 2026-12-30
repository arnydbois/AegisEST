//===============================================================================================================
// Name        : AuthorizationSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : What a device may request, as an operator writes it.
// Description : Converts names between their text and the encoded form that is compared with the requests, and
//               refuses those that are not valid.
//===============================================================================================================

using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Security;

namespace AegisEST.Inventory;

/// <summary>What a device may request with a profile, as an operator writes it.</summary>
public record AuthorizationSettings
{
    // Forms of names that are supported, with their numbers in GeneralName (RFC 5280, section 4.2.1.6).
    private static readonly Asn1Tag DnsNameTag = new(TagClass.ContextSpecific, 2);
    private static readonly Asn1Tag IpAddressTag = new(TagClass.ContextSpecific, 7);

    /// <summary>
    /// Accepted subjects, in the order in which the device writes them, such as <c>O=Example, CN=sw1</c>.
    /// </summary>
    public required IReadOnlyList<string> Subjects { get; init; }

    /// <summary>DNS names that a request may contain.</summary>
    public IReadOnlyList<string> DnsNames { get; init; } = [];

    /// <summary>IP addresses that a request may contain.</summary>
    public IReadOnlyList<string> IpAddresses { get; init; } = [];

    /// <summary>Whether the device may renew by itself.</summary>
    public bool RenewalAllowed { get; init; } = true;

    /// <summary>Writes a stored authorization as an operator would.</summary>
    public static AuthorizationSettings From(DeviceProfile allowed)
    {
        ArgumentNullException.ThrowIfNull(allowed);
        var names = allowed.AlternativeNames.Select(n => new AsnReader(n, AsnEncodingRules.DER)).ToList();
        return new()
        {
            Subjects = [.. allowed.Subjects.Select(s => new X500DistinguishedName(s).Decode(X500DistinguishedNameFlags.None))],
            DnsNames = [.. names.Where(n => n.PeekTag() == DnsNameTag)
                .Select(n => n.ReadCharacterString(UniversalTagNumber.IA5String, DnsNameTag))],
            IpAddresses = [.. names.Where(n => n.HasData && n.PeekTag() == IpAddressTag)
                .Select(n => new IPAddress(n.ReadOctetString(IpAddressTag)).ToString())],
            RenewalAllowed = allowed.RenewalAllowed,
        };
    }

    /// <summary>Describes what is accepted, for the audit log.</summary>
    public string Describe() =>
        $"subjects {string.Join(" or ", Subjects)}; names {string.Join(' ', DnsNames.Concat(IpAddresses))}; "
        + $"renewal {(RenewalAllowed ? "allowed" : "refused")}";

    /// <summary>Checks the settings and converts them.</summary>
    /// <param name="device">Device.</param>
    /// <param name="profile">Name of the profile.</param>
    /// <exception cref="InvalidDataException">A name is not valid.</exception>
    public DeviceProfile Convert(Guid device, string profile)
    {
        // An empty subject would match a request without any name.
        if (Subjects.Count == 0 || Subjects.Any(string.IsNullOrWhiteSpace))
        {
            throw new InvalidDataException("A device needs at least one subject for each profile, and none can be empty.");
        }

        // The JSON reader checks that a list is not null, but not that its entries are not.
        if (DnsNames.Concat(IpAddresses).Any(n => n is null))
        {
            throw new InvalidDataException($"A name for the profile {profile} is empty.");
        }

        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in DnsNames)
        {
            if (name.Contains('*', StringComparison.Ordinal))
            {
                throw new InvalidDataException($"{name}: wildcards are not supported.");
            }

            Read(name, $"\"{name}\" is not a valid DNS name.", n =>
            {
                names.AddDnsName(n);
                return 0;
            });
        }

        foreach (var text in IpAddresses)
        {
            // .NET also reads "1" as an address.
            names.AddIpAddress(Read(text, $"\"{text}\" is not a valid IP address.", t =>
                IPAddress.Parse(t) is var address && (address.AddressFamily != AddressFamily.InterNetwork || address.ToString() == t)
                    ? address
                    : throw new FormatException()));
        }

        // The names are stored encoded, as they are found in a request, so that comparing them needs no conversion.
        return new(device, profile)
        {
            Subjects = [.. Subjects.Select(s => Read(
                s, $"\"{s}\" is not a valid subject. Write it as O=Example, CN=sw1.", t => new X500DistinguishedName(t, X500DistinguishedNameFlags.None).RawData))],
            AlternativeNames = DnsNames.Count + IpAddresses.Count == 0
                ? []
                : SubjectName.ReadAlternativeNames(names.Build().RawData),
            RenewalAllowed = RenewalAllowed,
        };
    }

    /// <summary>Reads a name, and says which one is wrong.</summary>
    private static T Read<T>(string text, string mistake, Func<string, T> read)
    {
        try
        {
            return read(text);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            throw new InvalidDataException(mistake, e);
        }
    }
}

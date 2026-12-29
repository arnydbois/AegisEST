//===============================================================================================================
// Name        : ProfileSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Profile, as an administrator writes it.
// Description : Checks the settings of a file or of the API, and converts them into a CertificateProfile.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using AegisEST.Security;

namespace AegisEST.Inventory;

/// <summary>A profile, as an administrator writes it.</summary>
public abstract partial record ProfileSettings
{
    /// <summary>
    /// Longest period accepted, in days: a hundred years. A longer one is a mistake, and could overflow a date.
    /// </summary>
    private const int LongestPeriod = 36525;

    /// <summary>Name of the profile at the authority, such as an AD CS template.</summary>
    public required string AuthorityProfile { get; init; }

    /// <summary>EST labels that select the profile.</summary>
    public IReadOnlyList<string> Labels { get; init; } = [];

    /// <summary>Whether the profile is also used when a device sends no label.</summary>
    public bool Default { get; init; }

    /// <summary>Usages accepted and expected, as object identifiers.</summary>
    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } =
        [Oids.ServerAuthentication, Oids.ClientAuthentication];

    /// <summary>Longest validity accepted for a certificate, in days.</summary>
    public int MaximumValidityDays { get; init; } = 732;

    /// <summary>Whether a renewal may keep its key.</summary>
    public KeyReuse KeyReuse { get; init; }

    /// <summary>Maximum age of a key that a renewal may keep, in days.</summary>
    public int MaximumKeyAgeDays { get; init; } = 1461;

    /// <summary>Whether requests must carry <c>tls-unique</c>, and therefore use TLS 1.2.</summary>
    public bool ChannelBindingRequired { get; init; }

    /// <summary>
    /// Domains to which the names of the devices must belong, such as <c>switches.example.com</c>. Without any, an
    /// operator can give any name to a device.
    /// </summary>
    public IReadOnlyList<string> DnsDomains { get; init; } = [];

    /// <summary>Checks the settings and converts them.</summary>
    /// <param name="name">Name of the profile.</param>
    /// <param name="authorities">Certificates of the accepted authorities, in PEM, root included.</param>
    /// <exception cref="InvalidDataException">A setting is not valid.</exception>
    protected CertificateProfile Convert(string name, IEnumerable<string> authorities)
    {
        ArgumentNullException.ThrowIfNull(authorities);
        InventoryName.Check(name);
        Check(
            !string.IsNullOrWhiteSpace(AuthorityProfile) && !AuthorityProfile.Any(char.IsControl),
            "the name of the authority profile is not valid.");

        // A null label would stand for the default one.
        Check(Labels.All(l => l is not null), "a label is empty.");
        Check(
            ExtendedKeyUsages.Count > 0 && ExtendedKeyUsages.All(u => u is not null && ObjectIdentifier().IsMatch(u)),
            "the extended key usages must be object identifiers.");
        Check(
            MaximumValidityDays is > 0 and <= LongestPeriod && MaximumKeyAgeDays is > 0 and <= LongestPeriod,
            $"a period must be between 1 and {LongestPeriod} days.");
        Check(
            DnsDomains.All(DomainLimit.IsDomain),
            "a domain is not valid. Write it as example.com, without a star or a dot at the beginning.");
        return new(name, AuthorityProfile)
        {
            Authorities = ReadAuthorities(),
            ExtendedKeyUsages = ExtendedKeyUsages,
            RequestPolicy = new() { ExtendedKeyUsages = ExtendedKeyUsages },
            MaximumValidity = TimeSpan.FromDays(MaximumValidityDays),
            KeyReuse = KeyReuse,
            MaximumKeyAge = TimeSpan.FromDays(MaximumKeyAgeDays),
            ChannelBindingRequired = ChannelBindingRequired,
            DnsDomains = [.. DnsDomains.Select(d => d.ToLowerInvariant())],
        };

        // Every message starts with the name of the profile, which matters in a file that holds several.
        void Check(bool condition, string problem)
        {
            if (!condition)
            {
                throw new InvalidDataException($"{name}: {problem}");
            }
        }

        // Without the root, no chain could end, and every certificate would be refused later without a clear reason.
        List<byte[]> ReadAuthorities()
        {
            var found = new X509Certificate2Collection();
            try
            {
                foreach (var text in authorities)
                {
                    found.ImportFromPem(text);
                }

                Check(
                    found.All(a => a.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority)),
                    "one of the certificates is not an authority.");
                Check(
                    found.Any(a => a.SubjectName.RawData.AsSpan().SequenceEqual(a.IssuerName.RawData)),
                    "the authorities do not contain the root.");
                return [.. found.Select(a => a.RawData)];
            }
            catch (CryptographicException e)
            {
                throw new InvalidDataException($"{name}: an authority cannot be read. {e.Message}", e);
            }
            finally
            {
                foreach (var authority in found)
                {
                    authority.Dispose();
                }
            }
        }
    }

    // Numbers separated by dots, without useless zeros. The end is written \z because $ accepts a final line break.
    [GeneratedRegex(@"^[0-2](\.(0|[1-9][0-9]{0,38})){1,30}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ObjectIdentifier();
}

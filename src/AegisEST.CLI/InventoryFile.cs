using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Security;
using AegisEST.Storage;

namespace AegisEST.CLI;

/// <summary>Profiles and devices to add to the database.</summary>
internal sealed record InventoryFile
{
    public IReadOnlyList<ProfileEntry> Profiles { get; init; } = [];

    public IReadOnlyList<DeviceEntry> Devices { get; init; } = [];

    /// <summary>
    /// Saves everything. An existing device keeps its state: importing a file never lifts a ban.
    /// </summary>
    public int Apply(StorageSession session, string folder)
    {
        foreach (var profile in Profiles)
        {
            session.Save(profile.Convert(folder));
            foreach (var label in profile.Labels)
            {
                if (!EstPath.IsValidLabel(label))
                {
                    throw new InvalidDataException($"{label} cannot be used as a label.");
                }

                session.SaveLabel(label, profile.Name);
            }

            if (profile.Default)
            {
                session.SaveLabel(null, profile.Name);
            }
        }

        foreach (var entry in Devices)
        {
            var device = session.FindDevice(entry.Name);
            if (device is null)
            {
                device = new(Guid.NewGuid(), entry.Name);
                session.Save(device);
            }

            foreach (var allowed in entry.Profiles)
            {
                if (session.FindProfile(allowed.Profile) is null)
                {
                    throw new InvalidDataException($"{entry.Name}: the profile {allowed.Profile} does not exist.");
                }

                session.Save(allowed.Convert(device.Id));
            }
        }

        return Devices.Count;
    }
}

internal sealed record ProfileEntry
{
    public required string Name { get; init; }

    public required string AuthorityProfile { get; init; }

    /// <summary>PEM files with the accepted authorities, up to and including the root.</summary>
    public required IReadOnlyList<string> AuthorityFiles { get; init; }

    public IReadOnlyList<string> Labels { get; init; } = [];

    public bool Default { get; init; }

    public IReadOnlyList<string> ExtendedKeyUsages { get; init; } =
        [Oids.ServerAuthentication, Oids.ClientAuthentication];

    public int MaximumValidityDays { get; init; } = 732;

    public KeyReuse KeyReuse { get; init; }

    public int MaximumKeyAgeDays { get; init; } = 1461;

    public bool ChannelBindingRequired { get; init; }

    public CertificateProfile Convert(string folder)
    {
        if (AuthorityProfile.Any(char.IsControl))
        {
            throw new InvalidDataException($"{Name}: the name of the authority profile is not valid.");
        }

        var authorities = new X509Certificate2Collection();
        try
        {
            foreach (var file in AuthorityFiles)
            {
                authorities.ImportFromPemFile(Path.Combine(folder, file));
            }
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException($"{Name}: an authority file cannot be read. {e.Message}", e);
        }

        if (!authorities.Any(a => a.SubjectName.RawData.AsSpan().SequenceEqual(a.IssuerName.RawData)))
        {
            throw new InvalidDataException($"{Name}: the authority files do not contain the root.");
        }

        return new(Name, AuthorityProfile)
        {
            Authorities = [.. authorities.Select(a => a.RawData)],
            ExtendedKeyUsages = ExtendedKeyUsages,
            RequestPolicy = new() { ExtendedKeyUsages = ExtendedKeyUsages },
            MaximumValidity = TimeSpan.FromDays(MaximumValidityDays),
            KeyReuse = KeyReuse,
            MaximumKeyAge = TimeSpan.FromDays(MaximumKeyAgeDays),
            ChannelBindingRequired = ChannelBindingRequired,
        };
    }
}

internal sealed record DeviceEntry
{
    public required string Name { get; init; }

    public required IReadOnlyList<AllowedEntry> Profiles { get; init; }
}

internal sealed record AllowedEntry
{
    public required string Profile { get; init; }

    /// <summary>Accepted subjects, in the order in which the device writes them, such as <c>O=Example, CN=sw1</c>.</summary>
    public required IReadOnlyList<string> Subjects { get; init; }

    public IReadOnlyList<string> DnsNames { get; init; } = [];

    public IReadOnlyList<string> IpAddresses { get; init; } = [];

    public bool RenewalAllowed { get; init; } = true;

    public DeviceProfile Convert(Guid device)
    {
        var names = new SubjectAlternativeNameBuilder();
        try
        {
            foreach (var name in DnsNames)
            {
                names.AddDnsName(name);
            }

            foreach (var address in IpAddresses)
            {
                names.AddIpAddress(IPAddress.Parse(address));
            }

            return new(device, Profile)
            {
                Subjects = [.. Subjects.Select(s => new X500DistinguishedName(s, X500DistinguishedNameFlags.None).RawData)],
                AlternativeNames = DnsNames.Count + IpAddresses.Count == 0
                    ? []
                    : SubjectName.ReadAlternativeNames(names.Build().RawData),
                RenewalAllowed = RenewalAllowed,
            };
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            throw new InvalidDataException($"A name of the profile {Profile} is not valid. {e.Message}", e);
        }
    }
}

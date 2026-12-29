//===============================================================================================================
// Name        : Forms.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Content of the forms while someone fills them.
// Description : Converts the texts of the page into the values of the API, and back.
//===============================================================================================================

namespace AegisEST.Web;

/// <summary>What a device may request, while an operator writes it.</summary>
public sealed class AuthorizationForm
{
    // Texts exactly as they are typed. They are only cut into values when the form is sent.
    public string Subjects { get; set; } = "";

    public string DnsNames { get; set; } = "";

    public string IpAddresses { get; set; } = "";

    public bool RenewalAllowed { get; set; } = true;

    /// <summary>Fills the form with what the device may request now.</summary>
    public static AuthorizationForm From(DeviceAuthorization allowed)
    {
        ArgumentNullException.ThrowIfNull(allowed);
        return new()
        {
            Subjects = Lines.Write(allowed.Subjects),
            DnsNames = Lines.Write(allowed.DnsNames),
            IpAddresses = Lines.Write(allowed.IpAddresses),
            RenewalAllowed = allowed.RenewalAllowed,
        };
    }

    /// <summary>Reads the form, when the address already gives the profile.</summary>
    public AuthorizationRequest Read() =>
        new(Lines.Read(Subjects), Lines.Read(DnsNames), Lines.Read(IpAddresses), RenewalAllowed);

    /// <summary>Reads the form, for a device that is being added.</summary>
    public DeviceAuthorization Read(string profile) =>
        new(profile, Lines.Read(Subjects), Lines.Read(DnsNames), Lines.Read(IpAddresses), RenewalAllowed);
}

/// <summary>A profile, while an administrator writes it. A new one has the default values of the API.</summary>
public sealed class ProfileForm
{
    // Extended key usages of RFC 5280 (section 4.2.1.12): server and client authentication.
    public const string Server = "1.3.6.1.5.5.7.3.1";
    public const string Client = "1.3.6.1.5.5.7.3.2";

    public string AuthorityProfile { get; set; } = "";

    public string Authorities { get; set; } = "";

    public string Labels { get; set; } = "";

    public bool Default { get; set; }

    public bool ServerUsage { get; set; } = true;

    public bool ClientUsage { get; set; } = true;

    public string OtherUsages { get; set; } = "";

    public int MaximumValidityDays { get; set; } = 732;

    public string KeyReuse { get; set; } = "forbidden";

    public int MaximumKeyAgeDays { get; set; } = 1461;

    public bool ChannelBindingRequired { get; set; }

    public string DnsDomains { get; set; } = "";

    /// <summary>Fills the form with the current settings of a profile.</summary>
    public static ProfileForm From(ProfileView profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return new()
        {
            AuthorityProfile = profile.AuthorityProfile,
            Authorities = profile.Authorities,
            Labels = Lines.Write(profile.Labels),
            Default = profile.Default,
            ServerUsage = profile.ExtendedKeyUsages.Contains(Server),
            ClientUsage = profile.ExtendedKeyUsages.Contains(Client),
            // The two usual ones have their own boxes. Every other one stays visible, so that saving loses nothing.
            OtherUsages = Lines.Write(profile.ExtendedKeyUsages.Except([Server, Client])),
            MaximumValidityDays = profile.MaximumValidityDays,
            KeyReuse = profile.KeyReuse,
            MaximumKeyAgeDays = profile.MaximumKeyAgeDays,
            ChannelBindingRequired = profile.ChannelBindingRequired,
            DnsDomains = Lines.Write(profile.DnsDomains),
        };
    }

    /// <summary>Reads the form. The API checks the values.</summary>
    public ProfileRequest Read() => new(
        AuthorityProfile.Trim(), Authorities, Lines.Read(Labels), Default,
        [.. ServerUsage ? [Server] : Array.Empty<string>(), .. ClientUsage ? [Client] : Array.Empty<string>(), .. Lines.Read(OtherUsages)],
        MaximumValidityDays, KeyReuse, MaximumKeyAgeDays, ChannelBindingRequired, Lines.Read(DnsDomains));
}

/// <summary>Lists are written with one value on each line.</summary>
internal static class Lines
{
    /// <summary>Reads the values. Spaces and empty lines are ignored.</summary>
    public static IReadOnlyList<string> Read(string text) =>
        text.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Writes the values.</summary>
    public static string Write(IEnumerable<string> values) => string.Join('\n', values);
}

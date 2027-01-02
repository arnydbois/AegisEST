//===============================================================================================================
// Name        : IntranetZone.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Lets the browsers of this server give the Windows session to the web interface.
// Description : Edge and Chrome only give it to the sites of the local intranet zone of Windows, and a whole DNS name is
//               not in it. The site is added for every user of this server, and for HTTPS only. The MSI removes it with
//               the program. A group policy that assigns the sites to the zones can replace this setting.
//===============================================================================================================

using System.Runtime.Versioning;
using Microsoft.Win32;

namespace AegisEST.Installation;

/// <summary>Puts one site in the local intranet zone.</summary>
internal static class IntranetZone
{
    /// <summary>Key of the sites of each zone.</summary>
    public const string Map = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\";

    // The MSI reads this value, to know what to remove.
    private const string Product = @"HKEY_LOCAL_MACHINE\SOFTWARE\AegisEST";
    private const string Site = "TrustedSite";

    private const string Scheme = "https";
    private const int LocalIntranet = 1;

    // Windows uses the second list when the enhanced security of Internet Explorer is on, as it is on a new server.
    private static readonly string[] Lists = ["Domains", "EscDomains"];

    /// <summary>Reads the name of the site, or gives an empty text if it is not in the zone.</summary>
    [SupportedOSPlatform("windows")]
    public static string Read() =>
        Registry.GetValue(Product, Site, null) is string { Length: > 0 } path
        && Lists.All(l => Registry.GetValue($@"{Map}{l}\{path}", Scheme, null) is LocalIntranet)
            ? NameOf(path) : "";

    /// <summary>Puts the site in the zone, in place of the previous one. An empty name only removes that one.</summary>
    /// <param name="name">DNS name, already checked.</param>
    [SupportedOSPlatform("windows")]
    public static void Write(string name)
    {
        using var product = Registry.LocalMachine.CreateSubKey(Product[(Product.IndexOf('\\') + 1)..]);
        if (product.GetValue(Site) is string { Length: > 0 } old)
        {
            foreach (var list in Lists)
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"{Map[(Map.IndexOf('\\') + 1)..]}{list}\{old}", writable: true);
                key?.DeleteValue(Scheme, throwOnMissingValue: false);
            }

            product.DeleteValue(Site);
        }

        if (name.Length == 0)
        {
            return;
        }

        // Written first: what follows can then always be removed.
        var path = PathOf(name);
        product.SetValue(Site, path);
        foreach (var list in Lists)
        {
            Registry.SetValue($@"{Map}{list}\{path}", Scheme, LocalIntranet, RegistryValueKind.DWord);
        }
    }

    /// <summary>Gives the key of a name: the domain, then what comes before it.</summary>
    internal static string PathOf(string name)
    {
        var labels = name.Split('.');
        var domain = string.Join('.', labels[^2..]);
        return labels.Length == 2 ? domain : $@"{domain}\{string.Join('.', labels[..^2])}";
    }

    /// <summary>Gives the name of a key.</summary>
    internal static string NameOf(string path) => path.Split('\\', 2) is [var domain, var host] ? $"{host}.{domain}" : path;
}

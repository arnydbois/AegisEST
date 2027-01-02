//===============================================================================================================
// Name        : Rules.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Rules shared by the settings of both roles.
// Description : Form of an account, an authority, a folder and a network. The paths are those of Windows, even in tests
//               on another system.
//===============================================================================================================

using System.Net;
using System.Text.RegularExpressions;

namespace AegisEST.Installation;

/// <summary>A value that cannot be used.</summary>
/// <param name="Setting">Name of the property that holds it, so that a window can point at it.</param>
/// <param name="Text">Key of the explanation, in the texts of the assistants.</param>
/// <param name="Value">Value or part of it that is wrong.</param>
public sealed record Problem(string Setting, string Text, string Value = "");

/// <summary>Rules of the values that an administrator enters.</summary>
internal static partial class Rules
{
    /// <summary>Checks the name of a gMSA.</summary>
    public static IEnumerable<Problem> CheckAccount(string setting, string value) =>
        Gmsa().IsMatch(value) ? [] : [new(setting, "BadGmsa", value)];

    /// <summary>Checks the address of an authority.</summary>
    public static IEnumerable<Problem> CheckAuthority(string setting, string value) =>
        value.Split('\\') is [var server, var name] && !string.IsNullOrWhiteSpace(server) && !string.IsNullOrWhiteSpace(name)
            ? [] : [new(setting, "BadAuthority", value)];

    /// <summary>Checks folders that must be on a local disk, and separate from each other.</summary>
    public static IEnumerable<Problem> CheckFolders(params (string Setting, string Path)[] folders)
    {
        for (var i = 0; i < folders.Length; i++)
        {
            var (setting, path) = folders[i];
            if (!LocalFolder().IsMatch(path) || path.Split('\\').Any(p => p is "." or ".."))
            {
                yield return new(setting, "BadFolder", path);
            }
            else if (folders[..i].Any(f => Contains(f.Path, path) || Contains(path, f.Path)))
            {
                // Each folder is open to one account only, which would not be true for a folder inside another.
                yield return new(setting, "SharedFolder", path);
            }
        }
    }

    /// <summary>Checks that a new folder is empty.</summary>
    /// <param name="setting">Name of the setting.</param>
    /// <param name="path">Folder chosen.</param>
    /// <param name="current">Folder in use, which already holds the files of AegisEST.</param>
    public static IEnumerable<Problem> CheckContent(string setting, string path, string current) =>
        // The rights of the folder will change, which must not touch the files of another program.
        !path.Equals(current, StringComparison.OrdinalIgnoreCase) && Directory.Exists(path)
            && Directory.EnumerateFileSystemEntries(path).Any()
            ? [new(setting, "UsedFolder", path)] : [];

    /// <summary>Separates the networks, which an administrator can write with commas, spaces or lines.</summary>
    public static IReadOnlyList<string> SplitNetworks(string value) =>
        value.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Writes a mask as a length: Windows gives <c>192.0.2.0/255.255.255.0</c> for <c>192.0.2.0/24</c>.</summary>
    public static string Shorten(string network)
    {
        if (network.Split('/') is not [var address, var last] || !last.Contains('.', StringComparison.Ordinal)
            || !IPAddress.TryParse(last, out var mask))
        {
            return network;
        }

        var length = mask.GetAddressBytes().Sum(b => int.PopCount(b));
        return length == 32 ? address : $"{address}/{length}";
    }

    /// <summary>Whether two lists name the same networks, whatever their order and their form.</summary>
    public static bool SameNetworks(string first, string second)
    {
        return Read(first).SetEquals(Read(second));

        static HashSet<string> Read(string value) => [.. SplitNetworks(value).Select(n =>
        {
            var network = Shorten(n);
            return (IPNetwork.TryParse(network, out var found)
                ? found.PrefixLength == (found.BaseAddress.GetAddressBytes().Length * 8) ? found.BaseAddress.ToString() : found.ToString()
                : IPAddress.TryParse(network, out var address) ? address.ToString() : network).ToUpperInvariant();
        })];
    }

    /// <summary>Folder that holds a file.</summary>
    public static string Parent(string path) => path.LastIndexOf('\\') is > 0 and var end ? path[..end] : "";

    /// <summary>Whether the Windows firewall accepts this network.</summary>
    public static bool IsNetwork(string value) =>
        value is "*"
        || value.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase)
        || (value.Contains('/', StringComparison.Ordinal) ? IPNetwork.TryParse(value, out _) : IsAddress(value))
        || (value.Split('-') is [var first, var last] && IsAddress(first) && IsAddress(last));

    /// <summary>Whether this is a folder of a partition, and not a share or the partition itself.</summary>
    public static bool IsLocal(string path) => LocalFolder().IsMatch(path);

    /// <summary>Whether this is a whole address. .NET also reads <c>10</c> as 0.0.0.10.</summary>
    public static bool IsAddress(string value) =>
        IPAddress.TryParse(value, out var address) && (value.Contains(':', StringComparison.Ordinal) || address.ToString() == value);

    /// <summary>Whether this is the address of a web interface, with its port.</summary>
    public static bool IsWebAddress(string value) => HostName().IsMatch(WebShortcut.NameOf(value));

    private static bool Contains(string folder, string other) =>
        (other.TrimEnd('\\') + '\\').StartsWith(folder.TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase);

    [GeneratedRegex(@"^[^\\/""\p{C}]+\\[^\\/""\p{C}]+\z")]
    public static partial Regex Member();

    [GeneratedRegex(@"^https://([^:/]+):[0-9]+/\z")]
    internal static partial Regex WebAddress();

    [GeneratedRegex(@"^[0-9A-Fa-f]{40}\z")]
    public static partial Regex Thumbprint();

    /// <summary>A DNS name with its domain, without the dot at the end.</summary>
    [GeneratedRegex(@"^(?=.{4,253}\z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]\z")]
    public static partial Regex HostName();

    /// <summary>The name of a computer of the domain, as Windows shows it.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z")]
    public static partial Regex ComputerName();

    /// <summary>The name of a gMSA without its domain. Windows does not accept more than 15 characters.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,14}\z")]
    public static partial Regex ManagedName();

    /// <summary>The name of a group, with or without its domain. No character needs an escape in the directory.</summary>
    [GeneratedRegex(@"^([^\\/""\p{C}]+\\)?[\p{L}\p{N}_.][\p{L}\p{N}_. -]{0,62}(?<! )\z")]
    public static partial Regex GroupName();

    /// <summary>A gMSA is written with its domain, and ends with a dollar sign.</summary>
    [GeneratedRegex(@"^[^\\/""\s]+\\[^\\/""\s]+\$\z")]
    private static partial Regex Gmsa();

    /// <summary>A folder of a partition, but not the partition itself: its rights will be changed.</summary>
    [GeneratedRegex(@"^[A-Za-z]:(\\[^\\/:*?""<>|\p{C}]+)+\\?\z")]
    private static partial Regex LocalFolder();
}

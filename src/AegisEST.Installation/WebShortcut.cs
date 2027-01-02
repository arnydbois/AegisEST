//===============================================================================================================
// Name        : WebShortcut.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Shortcut to the web interface, on the desktop.
// Description : A text file that Windows opens with the browser of the user. It is on the desktop that all the users of
//               this server share. The MSI removes it with the program.
//===============================================================================================================

namespace AegisEST.Installation;

/// <summary>Shortcut that opens the web interface in the browser.</summary>
public static class WebShortcut
{
    // The MSI removes the file with this name.
    private const string Name = "AegisEST.url";

    private const string AddressLine = "URL=";

    private static string File =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), Name);

    /// <summary>Gives the address of the web interface.</summary>
    /// <param name="name">DNS name.</param>
    /// <param name="listen">Address and port on which it listens.</param>
    public static string Address(string name, string listen)
    {
        ArgumentNullException.ThrowIfNull(listen);
        return $"https://{name}:{listen[(listen.LastIndexOf(':') + 1)..]}/";
    }

    /// <summary>Gives the DNS name in an address, as it was typed, or an empty text.</summary>
    /// <remarks><see cref="Uri.Host"/> would change its case, and the shortcut would always seem to need an update.</remarks>
    public static string NameOf(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Rules.WebAddress().Match(address) is { Success: true } match ? match.Groups[1].Value : "";
    }

    /// <summary>Reads the address of the shortcut, or gives an empty text if there is none.</summary>
    internal static string Read() => System.IO.File.Exists(File) ? ReadAddress(System.IO.File.ReadLines(File)) : "";

    /// <summary>Finds the address in the lines of a shortcut.</summary>
    internal static string ReadAddress(IEnumerable<string> lines) =>
        lines.FirstOrDefault(l => l.StartsWith(AddressLine, StringComparison.OrdinalIgnoreCase))?[AddressLine.Length..].Trim() ?? "";

    /// <summary>Creates the shortcut, or removes it if the address is empty.</summary>
    /// <param name="address">Address, already checked.</param>
    /// <param name="icon">Program that gives its icon.</param>
    internal static void Write(string address, string icon)
    {
        if (address.Length == 0)
        {
            System.IO.File.Delete(File);
            return;
        }

        System.IO.File.WriteAllText(File, Content(address, icon));
    }

    /// <summary>Writes the lines of the shortcut.</summary>
    internal static string Content(string address, string icon) =>
        $"[InternetShortcut]\r\n{AddressLine}{address}\r\nIconFile={icon}\r\nIconIndex=0\r\n";
}

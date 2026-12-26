namespace AegisEST.Inventory;

/// <summary>Names of devices and profiles.</summary>
public static class InventoryName
{
    private const int LongestName = 128;

    /// <summary>
    /// Checks a name. A device sends its name with its code, separated by a colon, and both kinds of names are part of
    /// the addresses of the API.
    /// </summary>
    /// <exception cref="InvalidDataException">The name is not valid.</exception>
    public static string Check(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.Length is > 0 and <= LongestName && name.Trim() == name && name is not ("." or "..")
            && !name.Any(c => char.IsControl(c) || c is ':' or '/' or '\\')
                ? name
                : throw new InvalidDataException(
                    $"\"{name}\" is not a valid name: use 1 to {LongestName} characters, without colon or slash.");
    }
}

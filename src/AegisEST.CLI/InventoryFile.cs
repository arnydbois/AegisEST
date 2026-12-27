//===============================================================================================================
// Name        : InventoryFile.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Inventory file read by the command "import".
// Description : Profiles and devices in JSON. Importing the same file twice changes nothing, and an import never
//               lifts a ban.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Inventory;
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
    public int Apply(StorageSession session, string folder, AuditAuthor author, DateTimeOffset now)
    {
        var editor = new InventoryEditor(session, author, now);

        // The profiles come first, since the devices refer to them.
        foreach (var profile in Profiles)
        {
            editor.Save(profile.Convert(folder));
            foreach (var label in profile.Labels)
            {
                editor.SaveLabel(label, profile.Name);
            }

            if (profile.Default)
            {
                editor.SaveLabel(null, profile.Name);
            }
        }

        foreach (var entry in Devices)
        {
            var device = session.FindDevice(entry.Name) ?? editor.AddDevice(entry.Name);
            foreach (var allowed in entry.Profiles)
            {
                editor.Save(device, allowed.Profile, allowed);
            }
        }

        return Devices.Count;
    }
}

/// <summary>A profile in the file, with the paths of its authorities instead of their content.</summary>
internal sealed record ProfileEntry : ProfileSettings
{
    public required string Name { get; init; }

    /// <summary>PEM files with the accepted authorities, up to and including the root.</summary>
    public required IReadOnlyList<string> AuthorityFiles { get; init; }

    /// <summary>Reads the authorities, whose paths start from the folder of the file.</summary>
    public CertificateProfile Convert(string folder) =>
        Convert(Name, AuthorityFiles.Select(f => File.ReadAllText(Path.Combine(folder, f))));
}

/// <summary>A device in the file.</summary>
internal sealed record DeviceEntry
{
    public required string Name { get; init; }

    public required IReadOnlyList<AllowedEntry> Profiles { get; init; }
}

/// <summary>What a device may request with one profile.</summary>
internal sealed record AllowedEntry : AuthorizationSettings
{
    public required string Profile { get; init; }
}

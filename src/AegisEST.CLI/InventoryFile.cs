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

internal sealed record ProfileEntry : ProfileSettings
{
    public required string Name { get; init; }

    /// <summary>PEM files with the accepted authorities, up to and including the root.</summary>
    public required IReadOnlyList<string> AuthorityFiles { get; init; }

    public CertificateProfile Convert(string folder) =>
        Convert(Name, AuthorityFiles.Select(f => File.ReadAllText(Path.Combine(folder, f))));
}

internal sealed record DeviceEntry
{
    public required string Name { get; init; }

    public required IReadOnlyList<AllowedEntry> Profiles { get; init; }
}

internal sealed record AllowedEntry : AuthorizationSettings
{
    public required string Profile { get; init; }
}

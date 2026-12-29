//===============================================================================================================
// Name        : InventoryEditor.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Changes the profiles and the devices.
// Description : Used by the command "import" and by the API. Only what really changes is written in the audit
//               log.
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Protocol;

namespace AegisEST.Storage;

/// <summary>
/// Changes the profiles and devices inside a transaction, and records what really changes. An error is an
/// <see cref="InvalidDataException"/>, and must cancel the transaction.
/// </summary>
/// <param name="session">Transaction.</param>
/// <param name="author">Author of the changes.</param>
/// <param name="now">Date.</param>
public sealed class InventoryEditor(StorageSession session, AuditAuthor author, DateTimeOffset now)
{
    /// <summary>Saves a profile. Its domains must include the names that its devices already have.</summary>
    public void Save(CertificateProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);

        // Otherwise, these devices could not renew any more, and nobody would know until their certificates expire.
        if (profile.DnsDomains.Count > 0)
        {
            foreach (var (device, allowed) in session.ListAuthorizations(profile.Name))
            {
                CheckDomains(device, profile, allowed);
            }
        }

        if (session.Save(profile))
        {
            Record(AuditAction.ProfileSaved, null, profile.Name, Describe(profile));
        }
    }

    /// <summary>Makes a label select a profile. <see langword="null"/> is the default label.</summary>
    public void SaveLabel(string? label, string profile)
    {
        if (label is not null && !EstPath.IsValidLabel(label))
        {
            throw new InvalidDataException($"{label} cannot be used as a label.");
        }

        if (session.SaveLabel(label, profile))
        {
            Record(AuditAction.LabelSaved, null, profile, Describe(label));
        }
    }

    /// <summary>Removes a label. <see langword="null"/> is the default label.</summary>
    public void RemoveLabel(string? label, string profile)
    {
        if (session.RemoveLabel(label))
        {
            Record(AuditAction.LabelRemoved, null, profile, Describe(label));
        }
    }

    /// <summary>Adds a device, which must not exist yet.</summary>
    public Device AddDevice(string name)
    {
        var device = new Device(Guid.NewGuid(), InventoryName.Check(name));
        session.Save(device);
        Record(AuditAction.DeviceAdded, device.Name, null, null);
        return device;
    }

    /// <summary>Saves what a device may request with a profile, and tells whether something changed.</summary>
    public bool Save(Device device, string profile, AuthorizationSettings allowed)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(allowed);
        var found = session.FindProfile(profile)
            ?? throw new InvalidDataException($"{device.Name}: the profile {profile} does not exist.");

        DeviceProfile converted;
        try
        {
            // The name of the device is added to the message: an import can hold hundreds of them.
            converted = allowed.Convert(device.Id, profile);
        }
        catch (InvalidDataException e)
        {
            throw new InvalidDataException($"{device.Name}: {e.Message}", e);
        }

        CheckDomains(device.Name, found, converted);
        var changed = session.Save(converted);
        if (changed)
        {
            Record(AuditAction.AuthorizationSaved, device.Name, profile, allowed.Describe());
        }

        return changed;
    }

    /// <summary>
    /// Removes a profile from a device and cancels its open codes. Its certificates are not revoked, but it can no
    /// longer renew them.
    /// </summary>
    /// <returns>Whether the device had this profile.</returns>
    public bool Remove(Device device, string profile)
    {
        ArgumentNullException.ThrowIfNull(device);
        if (!session.RemoveDeviceProfile(device.Id, profile))
        {
            return false;
        }

        foreach (var code in session.ListCodes(device.Id, profile)
            .Where(c => c.State is EnrollmentCodeState.Open or EnrollmentCodeState.Reserved))
        {
            session.Save(code with { State = EnrollmentCodeState.Cancelled });
        }

        Record(AuditAction.AuthorizationRemoved, device.Name, profile, null);
        return true;
    }

    /// <summary>Checks that the names of a device belong to the domains of the profile.</summary>
    private static void CheckDomains(string device, CertificateProfile profile, DeviceProfile allowed)
    {
        if (DomainLimit.FindRefusedName(profile, allowed.Subjects, allowed.AlternativeNames) is { } name)
        {
            throw new InvalidDataException(
                $"{device}: the name {name} is not below a domain of the profile {profile.Name}, which accepts "
                + $"{string.Join(", ", profile.DnsDomains)}.");
        }
    }

    /// <summary>Describes a label for the audit log.</summary>
    private static string Describe(string? label) => label is null ? "default label" : $"label {label}";

    /// <summary>Describes a whole profile for the audit log, with the fingerprints of its authorities.</summary>
    private static string Describe(CertificateProfile profile) => string.Create(
        CultureInfo.InvariantCulture,
        $"template {profile.AuthorityProfile}; usages {string.Join(' ', profile.ExtendedKeyUsages)}; "
        + $"at most {profile.MaximumValidity.TotalDays} days; key reuse {profile.KeyReuse}, "
        + $"{profile.MaximumKeyAge.TotalDays} days; channel binding required {profile.ChannelBindingRequired}; "
        + $"domains {(profile.DnsDomains.Count == 0 ? "not limited" : string.Join(' ', profile.DnsDomains))}; "
        + $"authorities {string.Join(' ', profile.Authorities.Select(a => Convert.ToHexString(SHA256.HashData(a))))}");

    /// <summary>Writes a change in the audit log.</summary>
    private void Record(AuditAction action, string? device, string? profile, string? detail) =>
        session.Record(new(now, author, action, AuditResult.Success)
        {
            Device = device,
            Profile = profile,
            Detail = detail,
        });
}

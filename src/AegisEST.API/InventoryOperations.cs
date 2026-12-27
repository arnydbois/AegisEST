//===============================================================================================================
// Name        : InventoryOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Operations of the API on profiles, devices and what they may request.
// Description : Second part of the class Operations. Every change is made in one transaction and written in the
//               audit log. A mistake in the request cancels the whole of it.
//===============================================================================================================

using AegisEST.Inventory;
using AegisEST.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;

namespace AegisEST.API;

/// <content>Profiles, and what devices may request.</content>
internal sealed partial class Operations
{
    /// <summary>
    /// Longest content of an import, in bytes. The other requests have a lower limit, set for the whole server.
    /// </summary>
    private const int LongestImport = 4 * 1024 * 1024;

    /// <summary>Most devices in one import, which holds the database during its whole transaction.</summary>
    private const int MostDevices = 1000;

    /// <summary>Gives a profile with its labels, which are stored apart.</summary>
    private static ProfileView Show(StorageSession session, CertificateProfile profile) =>
        ProfileView.From(profile, session.ListLabels(profile.Name));

    /// <summary>Lists the profiles.</summary>
    private async Task<Ok<IReadOnlyList<ProfileView>>> ListProfilesAsync(CancellationToken cancellationToken) =>
        TypedResults.Ok(await store.ChangeAsync<IReadOnlyList<ProfileView>>(
            s => [.. s.ListProfiles().Select(p => Show(s, p))], cancellationToken).ConfigureAwait(false));

    /// <summary>Gives one profile.</summary>
    private async Task<Results<Ok<ProfileView>, ProblemHttpResult>> FindProfileAsync(
        string name, CancellationToken cancellationToken) =>
        await store.ChangeAsync(s => s.FindProfile(name) is { } profile ? Show(s, profile) : null, cancellationToken)
            .ConfigureAwait(false) is { } found
            ? TypedResults.Ok(found)
            : Problems.UnknownProfile;

    /// <summary>Creates or replaces a profile. Its labels become exactly those of the request.</summary>
    private Task<IResult> SaveProfileAsync(
        string name, ProfileRequest request, HttpContext context, CancellationToken cancellationToken) =>
        EditAsync(
            (session, editor) =>
            {
                var profile = request.Convert(name);

                // A label designates one profile. Taking it from another one would change what its devices receive.
                foreach (var label in request.Labels)
                {
                    if (session.FindProfileByLabel(label) is { } owner && owner.Name != name)
                    {
                        return Problems.LabelInUse(label, owner.Name);
                    }
                }

                // The default profile is the one that answers without a label, stored as an empty label.
                var isNew = session.FindProfile(name) is null;
                editor.Save(profile);
                List<string?> labels = request.Default ? [null, .. request.Labels] : [.. request.Labels];
                foreach (var label in labels)
                {
                    editor.SaveLabel(label, name);
                }

                // What the request does not name any more is removed.
                foreach (var label in session.ListLabels(name).Except(labels))
                {
                    editor.RemoveLabel(label, name);
                }

                var view = Show(session, profile);
                return isNew
                    ? TypedResults.Created($"/api/v1/profiles/{Uri.EscapeDataString(name)}", view)
                    : TypedResults.Ok(view);
            },
            context, cancellationToken);

    /// <summary>Gives what a device may request, for each of its profiles.</summary>
    private async Task<Results<Ok<IReadOnlyList<DeviceAuthorization>>, ProblemHttpResult>> ListAuthorizationsAsync(
        string name, CancellationToken cancellationToken) =>
        await store.ChangeAsync(
            s => s.FindDevice(name) is { } device
                ? s.ListDeviceProfiles(device.Id).Select(DeviceAuthorization.Read).ToList()
                : null,
            cancellationToken).ConfigureAwait(false) is { } found
            ? TypedResults.Ok<IReadOnlyList<DeviceAuthorization>>(found)
            : Problems.UnknownDevice;

    /// <summary>Sets what a device may request with one profile.</summary>
    private Task<IResult> SaveAuthorizationAsync(
        string name, string profile, AuthorizationSettings request, HttpContext context,
        CancellationToken cancellationToken) =>
        EditAsync(
            (session, editor) =>
            {
                if (session.FindDevice(name) is not { } device)
                {
                    return Problems.UnknownDevice;
                }

                if (session.FindProfile(profile) is null)
                {
                    return Problems.UnknownProfile;
                }

                editor.Save(device, profile, request);
                return TypedResults.Ok(DeviceAuthorization.Read(session.FindDeviceProfile(device.Id, profile)!));
            },
            context, cancellationToken);

    /// <summary>Removes a profile from a device.</summary>
    private Task<IResult> RemoveAuthorizationAsync(
        string name, string profile, HttpContext context, CancellationToken cancellationToken) =>
        EditAsync(
            (session, editor) => session.FindDevice(name) is not { } device ? Problems.UnknownDevice
                : editor.Remove(device, profile) ? TypedResults.NoContent()
                : Problems.UnknownAuthorization,
            context, cancellationToken);

    /// <summary>Adds a device, which must not exist yet.</summary>
    private Task<IResult> AddDeviceAsync(
        DeviceRequest request, HttpContext context, CancellationToken cancellationToken) =>
        EditAsync(
            (session, editor) =>
            {
                CheckEntries(request);
                if (session.FindDevice(request.Name) is not null)
                {
                    return Problems.DeviceExists;
                }

                Save(session, editor, request);
                return TypedResults.Created(
                    $"/api/v1/devices/{Uri.EscapeDataString(request.Name)}",
                    Show(session, session.FindDevice(request.Name)!));
            },
            context, cancellationToken);

    /// <summary>Adds or changes several devices in one transaction: all of them, or none.</summary>
    private async Task<IResult> ImportDevicesAsync(
        DeviceImport request, HttpContext context, CancellationToken cancellationToken) =>
        request.Devices.Count is 0 or > MostDevices
            ? Problems.Invalid($"An import has between 1 and {MostDevices} devices.")
            : await EditAsync(
                (session, editor) =>
                {
                    var results = request.Devices.Select(d => Save(session, editor, d)).CountBy(r => r).ToDictionary();
                    return TypedResults.Ok(new DeviceImportResult(
                        results.GetValueOrDefault(Saved.Added), results.GetValueOrDefault(Saved.Changed),
                        results.GetValueOrDefault(Saved.Unchanged)));
                },
                context, cancellationToken).ConfigureAwait(false);

    /// <summary>What an import did with a device.</summary>
    private enum Saved
    {
        Added,
        Changed,
        Unchanged,
    }

    /// <summary>Adds or changes a device. What the request does not mention stays as it is.</summary>
    private static Saved Save(StorageSession session, InventoryEditor editor, DeviceRequest request)
    {
        CheckEntries(request);
        var existing = session.FindDevice(request.Name);
        var device = existing ?? editor.AddDevice(request.Name);
        var result = existing is null ? Saved.Added : Saved.Unchanged;
        foreach (var allowed in request.Profiles)
        {
            if (editor.Save(device, allowed.Profile, allowed) && result == Saved.Unchanged)
            {
                result = Saved.Changed;
            }
        }

        return result;
    }

    /// <summary>Refuses null entries: the JSON reader checks that a list is not null, but not what it contains.</summary>
    private static void CheckEntries(DeviceRequest? request)
    {
        if (request is null || request.Profiles.Any(p => p is null))
        {
            throw new InvalidDataException("A device or one of its profiles is empty.");
        }
    }

    /// <summary>Changes the inventory in one transaction, which a mistake in the request cancels.</summary>
    private async Task<IResult> EditAsync(
        Func<StorageSession, InventoryEditor, IResult> edit, HttpContext context, CancellationToken cancellationToken)
    {
        try
        {
            return await store.ChangeAsync(
                s => edit(s, new(s, Author(context), clock.GetUtcNow())), cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidDataException e)
        {
            return Problems.Invalid(e.Message);
        }
    }
}

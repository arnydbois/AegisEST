//===============================================================================================================
// Name        : Device.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Device of the inventory, with its state.
// Description : Authorized, disabled or banned, and the names that it may request with each profile.
//===============================================================================================================

namespace AegisEST.Inventory;

/// <summary>Stored state of a device.</summary>
public enum DeviceState
{
    /// <summary>The device may use the service, within the limits of its profiles.</summary>
    Authorized,

    /// <summary>Temporarily refused.</summary>
    Disabled,

    /// <summary>Refused, and its certificates are revoked.</summary>
    Banned,
}

/// <summary>A device known to the inventory.</summary>
/// <param name="Id">Identifier that never changes.</param>
/// <param name="Name">Unique name. Devices also send it as their user name with an enrollment code.</param>
public sealed record Device(Guid Id, string Name)
{
    /// <summary>State of the device.</summary>
    public DeviceState State { get; init; } = DeviceState.Authorized;

    /// <summary>Reason given by the operator who banned the device.</summary>
    public string? StateReason { get; init; }

    /// <summary>Renewals are refused until a new enrollment succeeds. Set when a device is reinstated.</summary>
    public bool EnrollmentRequired { get; init; }
}

/// <summary>A device in a list.</summary>
/// <param name="Device">Device.</param>
/// <param name="Profiles">Names of its profiles.</param>
/// <param name="FirstExpiry">End of validity of its current certificate that expires first.</param>
public sealed record DeviceSummary(Device Device, IReadOnlyList<string> Profiles, DateTimeOffset? FirstExpiry);

/// <summary>What a device may request with a profile.</summary>
/// <param name="DeviceId">Device.</param>
/// <param name="Profile">Name of the profile.</param>
public sealed record DeviceProfile(Guid DeviceId, string Profile)
{
    /// <summary>Accepted subjects, DER encoded. A request must match one of them exactly.</summary>
    public IReadOnlyList<byte[]> Subjects { get; init; } = [];

    /// <summary>Accepted alternative names, each as a DER encoded GeneralName. There are no wildcards.</summary>
    public IReadOnlyList<byte[]> AlternativeNames { get; init; } = [];

    /// <summary>Whether the device may renew its certificate.</summary>
    public bool RenewalAllowed { get; init; } = true;
}

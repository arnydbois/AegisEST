//===============================================================================================================
// Name        : DeviceLifecycle.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Bans, reinstates, disables and enables a device.
// Description : Same operations for the commands and for the API. A ban also cancels the codes and marks the
//               certificates to revoke.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;

namespace AegisEST.Lifecycle;

/// <summary>
/// Changes the state of a device. Each change takes effect as soon as the transaction is written, even if the authority
/// does not answer.
/// </summary>
public static class DeviceLifecycle
{
    /// <summary>
    /// Refuses the device for good, cancels its codes and marks its certificates as to be revoked. Can be repeated.
    /// </summary>
    /// <param name="session">Transaction.</param>
    /// <param name="deviceId">Device.</param>
    /// <param name="reason">Reason given by the operator.</param>
    /// <param name="author">Operator.</param>
    /// <param name="now">Current date.</param>
    /// <returns>Number of unexpired certificates that remain to be revoked.</returns>
    public static int Ban(
        IEnrollmentSession session, Guid deviceId, string reason, AuditAuthor author, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var device = Find(session, deviceId);
        session.Save(device with { State = DeviceState.Banned, StateReason = reason });

        // A code that was already given must not open enrollment again after a reinstatement.
        foreach (var code in session.ListCodes(deviceId)
            .Where(c => c.State is EnrollmentCodeState.Open or EnrollmentCodeState.Reserved))
        {
            session.Save(code with { State = EnrollmentCodeState.Cancelled });
        }

        var count = 0;

        // Only marked here: the control program revokes them, and tries again as long as the authority does not answer.
        // A withheld certificate is counted, but its revocation has been asked for already.
        foreach (var certificate in session.ListCertificates(deviceId)
            .Where(c => c.NotAfter > now && c.State != CertificateState.Revoked))
        {
            count++;
            if (certificate.State is CertificateState.Active or CertificateState.Replaced)
            {
                session.Save(certificate with { State = CertificateState.Revoking });
            }
        }

        Record(session, device, AuditAction.DeviceBanned, author, now, reason);
        return count;
    }

    /// <summary>
    /// Lifts a ban. The device must enroll again with a new code: its old certificates never become valid again.
    /// </summary>
    /// <exception cref="InvalidOperationException">The device is not banned.</exception>
    public static void Reinstate(
        IEnrollmentSession session, Guid deviceId, AuditAuthor author, DateTimeOffset now)
    {
        var device = Find(session, deviceId, DeviceState.Banned);
        session.Save(device with { State = DeviceState.Authorized, StateReason = null, EnrollmentRequired = true });
        Record(session, device, AuditAction.DeviceReinstated, author, now);
    }

    /// <summary>Refuses the device for a time. Its certificates stay valid elsewhere.</summary>
    /// <exception cref="InvalidOperationException">The device is not authorized.</exception>
    public static void Disable(
        IEnrollmentSession session, Guid deviceId, AuditAuthor author, DateTimeOffset now)
    {
        var device = Find(session, deviceId, DeviceState.Authorized);
        session.Save(device with { State = DeviceState.Disabled });
        Record(session, device, AuditAction.DeviceDisabled, author, now);
    }

    /// <summary>Accepts a disabled device again.</summary>
    /// <exception cref="InvalidOperationException">The device is not disabled. A ban is lifted otherwise.</exception>
    public static void Enable(
        IEnrollmentSession session, Guid deviceId, AuditAuthor author, DateTimeOffset now)
    {
        var device = Find(session, deviceId, DeviceState.Disabled);
        session.Save(device with { State = DeviceState.Authorized });
        Record(session, device, AuditAction.DeviceEnabled, author, now);
    }

    /// <summary>Writes the change in the audit log, in the same transaction.</summary>
    private static void Record(
        IEnrollmentSession session, Device device, AuditAction action, AuditAuthor author, DateTimeOffset now,
        string? reason = null) =>
        session.Record(new(now, author, action, AuditResult.Success) { Device = device.Name, Detail = reason });

    /// <summary>Finds a device, and checks the state that the change starts from.</summary>
    private static Device Find(IEnrollmentSession session, Guid id, DeviceState? expected = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        var device = session.FindDevice(id) ?? throw new InvalidOperationException("This device does not exist.");
        return expected is null || device.State == expected
            ? device
            : throw new InvalidOperationException($"{device.Name} is {device.State}, not {expected}.");
    }
}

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
    /// <param name="now">Current date.</param>
    /// <returns>Number of unexpired certificates that remain to be revoked.</returns>
    public static int Ban(IEnrollmentSession session, Guid deviceId, string reason, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var device = Find(session, deviceId);
        session.Save(device with { State = DeviceState.Banned, StateReason = reason });
        foreach (var code in session.ListCodes(deviceId)
            .Where(c => c.State is EnrollmentCodeState.Open or EnrollmentCodeState.Reserved))
        {
            session.Save(code with { State = EnrollmentCodeState.Cancelled });
        }

        var count = 0;
        foreach (var certificate in session.ListCertificates(deviceId)
            .Where(c => c.NotAfter > now && c.State != CertificateState.Revoked))
        {
            count++;
            if (certificate.State is CertificateState.Active or CertificateState.Replaced)
            {
                session.Save(certificate with { State = CertificateState.Revoking });
            }
        }

        return count;
    }

    /// <summary>
    /// Lifts a ban. The device must enroll again with a new code: its old certificates never become valid again.
    /// </summary>
    /// <exception cref="InvalidOperationException">The device is not banned.</exception>
    public static void Reinstate(IEnrollmentSession session, Guid deviceId)
    {
        var device = Find(session, deviceId, DeviceState.Banned);
        session.Save(device with { State = DeviceState.Authorized, StateReason = null, EnrollmentRequired = true });
    }

    /// <summary>Refuses the device for a time. Its certificates stay valid elsewhere.</summary>
    /// <exception cref="InvalidOperationException">The device is not authorized.</exception>
    public static void Disable(IEnrollmentSession session, Guid deviceId) =>
        session.Save(Find(session, deviceId, DeviceState.Authorized) with { State = DeviceState.Disabled });

    /// <summary>Accepts a disabled device again.</summary>
    /// <exception cref="InvalidOperationException">The device is not disabled. A ban is lifted otherwise.</exception>
    public static void Enable(IEnrollmentSession session, Guid deviceId) =>
        session.Save(Find(session, deviceId, DeviceState.Disabled) with { State = DeviceState.Authorized });

    private static Device Find(IEnrollmentSession session, Guid id, DeviceState? expected = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        var device = session.FindDevice(id) ?? throw new InvalidOperationException("This device does not exist.");
        return expected is null || device.State == expected
            ? device
            : throw new InvalidOperationException($"{device.Name} is {device.State}, not {expected}.");
    }
}

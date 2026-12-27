//===============================================================================================================
// Name        : IssuanceControl.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Stops and resumes the issuance for every device.
// Description : Emergency stop, for example during an intrusion. Bans and revocations go on.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Enrollment;

namespace AegisEST.Lifecycle;

/// <summary>
/// Stops and resumes the issuance of certificates for every device. Bans and revocations do not depend on it.
/// </summary>
public static class IssuanceControl
{
    /// <summary>Refuses every enrollment and renewal from now on. Can be repeated: the first stop is kept.</summary>
    /// <param name="session">Transaction.</param>
    /// <param name="reason">Reason given.</param>
    /// <param name="author">Operator or administrator.</param>
    /// <param name="now">Current date.</param>
    /// <returns>The stop in force.</returns>
    public static IssuanceStop Stop(IEnrollmentSession session, string reason, AuditAuthor author, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(author);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        if (session.FindIssuanceStop() is { } current)
        {
            return current;
        }

        var stop = new IssuanceStop(reason, author.Name, now);
        session.SaveIssuanceStop(stop);
        session.Record(new(now, author, AuditAction.IssuanceStopped, AuditResult.Success) { Detail = reason });
        return stop;
    }

    /// <summary>Accepts requests again.</summary>
    /// <returns>Whether the issuance was stopped.</returns>
    public static bool Resume(IEnrollmentSession session, AuditAuthor author, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(author);
        if (session.FindIssuanceStop() is null)
        {
            return false;
        }

        session.SaveIssuanceStop(null);
        session.Record(new(now, author, AuditAction.IssuanceResumed, AuditResult.Success));
        return true;
    }
}

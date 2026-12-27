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
    /// <param name="session">Transaction.</param>
    /// <param name="author">Administrator.</param>
    /// <param name="now">Current date.</param>
    /// <param name="withoutRecords">
    /// Accepts a restored database even if the records of the authority were not read, for when it no longer exists.
    /// </param>
    /// <returns>Whether the issuance was stopped.</returns>
    /// <exception cref="InvalidOperationException">The records must be read first.</exception>
    public static bool Resume(
        IEnrollmentSession session, AuditAuthor author, DateTimeOffset now, bool withoutRecords = false)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(author);
        if (session.FindIssuanceStop() is not { } stop)
        {
            return false;
        }

        var recordsMissing = stop.Restore == RestoreState.RecordsNotRead;
        if (recordsMissing && !withoutRecords)
        {
            throw new InvalidOperationException(
                "This database was restored, and the records of the authority have not been read since.");
        }

        session.SaveIssuanceStop(null);
        session.Record(new(now, author, AuditAction.IssuanceResumed, AuditResult.Success)
        {
            Detail = recordsMissing ? "The records of the authority were not read after the restore." : null,
        });
        return true;
    }
}

//===============================================================================================================
// Name        : IssuanceStop.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Emergency stop of the issuance.
// Description : Reason, author and date of the stop in force.
//===============================================================================================================

namespace AegisEST.Enrollment;

/// <summary>Emergency stop: every request is refused until an administrator resumes the issuance.</summary>
/// <param name="Reason">Reason given.</param>
/// <param name="Author">Account that stopped the issuance.</param>
/// <param name="At">Date.</param>
public sealed record IssuanceStop(string Reason, string? Author, DateTimeOffset At)
{
    /// <summary>What a restored database still waits for.</summary>
    public RestoreState Restore { get; init; }
}

/// <summary>
/// Whether the database was restored from a backup. It then lacks the last bans and the last certificates.
/// </summary>
public enum RestoreState
{
    /// <summary>It was not restored.</summary>
    None,

    /// <summary>It was restored, and the records of the authority have not been read since.</summary>
    RecordsNotRead,

    /// <summary>It was restored, and the records of the authority have been read. An administrator can decide.</summary>
    RecordsRead,
}

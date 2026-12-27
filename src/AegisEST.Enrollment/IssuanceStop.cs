namespace AegisEST.Enrollment;

/// <summary>Emergency stop: every request is refused until an administrator resumes the issuance.</summary>
/// <param name="Reason">Reason given.</param>
/// <param name="Author">Account that stopped the issuance.</param>
/// <param name="At">Date.</param>
public sealed record IssuanceStop(string Reason, string? Author, DateTimeOffset At);

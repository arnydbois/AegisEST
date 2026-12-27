//===============================================================================================================
// Name        : AuthorityMonitor.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Remembers the state of the exchanges with the authority.
// Description : Holds in memory the result of the last reading of each CRL and of the last comparison with the
//               records of the authority. The background work of the control program writes it, and the API
//               shows it.
//===============================================================================================================

namespace AegisEST.API;

/// <summary>Whether a CRL can be used.</summary>
public enum CrlState
{
    /// <summary>The program has just started.</summary>
    NotReadYet,

    /// <summary>Verified at the last attempt.</summary>
    Valid,

    /// <summary>The last attempt failed, but the last verified CRL is still in use.</summary>
    NotRefreshed,

    /// <summary>
    /// There is no unexpired CRL: the renewals that depend on it are refused, except if it is a delta CRL.
    /// </summary>
    Unavailable,
}

/// <summary>A configured CRL.</summary>
/// <param name="Address">Address or file.</param>
/// <param name="Delta">Whether it only completes another CRL. Renewals continue without it.</param>
/// <param name="State">Whether it can be used.</param>
/// <param name="Authority">Name of the authority that signed the last verified CRL.</param>
/// <param name="VerifiedAt">Date on which it was last read and verified.</param>
/// <param name="ThisUpdate">Date on which the authority made it.</param>
/// <param name="NextUpdate">End of its validity.</param>
/// <param name="Problem">Why the last attempt failed, sometimes in the language of the server.</param>
public sealed record CrlStatus(
    string Address, bool Delta, CrlState State, string? Authority, DateTimeOffset? VerifiedAt, DateTimeOffset? ThisUpdate,
    DateTimeOffset? NextUpdate, string? Problem);

/// <summary>Comparison of the database with the records of the authority.</summary>
/// <param name="ComparedAt">Date of the last complete comparison since the program started.</param>
/// <param name="Problem">Why it has failed since, sometimes in the language of the server.</param>
public sealed record RecordsStatus(DateTimeOffset? ComparedAt, string? Problem);

/// <summary>
/// Remembers how the last exchanges with the authority ended. It is empty when the program starts: these facts are only
/// true for a short time.
/// </summary>
/// <param name="crls">Configured addresses of the CRLs.</param>
/// <param name="canRevoke">Whether an authority is configured to revoke certificates.</param>
/// <param name="canReadRecords">Whether an authority is configured to read its records.</param>
/// <param name="deltaCrls">Configured addresses of the delta CRLs.</param>
public sealed class AuthorityMonitor(
    IEnumerable<string> crls, bool canRevoke, bool canReadRecords, IEnumerable<string>? deltaCrls = null)
{
    // Written by the background work and read by the API, at the same time.
    private readonly Lock _lock = new();
    private readonly Dictionary<string, CrlStatus> _crls = crls.Select(a => (Address: a, Delta: false))
        .Concat((deltaCrls ?? []).Select(a => (Address: a, Delta: true))).DistinctBy(c => c.Address)
        .ToDictionary(c => c.Address, c => new CrlStatus(
            c.Address, c.Delta, CrlState.NotReadYet, null, null, null, null, null));

    // Null means "not configured", which is not the same as "not compared yet".
    private RecordsStatus? _records = canReadRecords ? new(null, null) : null;

    /// <summary>Whether an authority is configured to revoke certificates.</summary>
    public bool CanRevoke { get; } = canRevoke;

    /// <summary>State of the comparison, or <see langword="null"/> if no authority is configured.</summary>
    public RecordsStatus? Records
    {
        get
        {
            lock (_lock)
            {
                return _records;
            }
        }
    }

    /// <summary>Gives the state of each CRL in the order of their addresses, complete ones first.</summary>
    public IReadOnlyList<CrlStatus> ListCrls(DateTimeOffset now)
    {
        lock (_lock)
        {
            // A CRL can expire between two attempts.
            return [.. _crls.Values.OrderBy(c => c.Delta).ThenBy(c => c.Address, StringComparer.Ordinal)
                .Select(c => c.NextUpdate <= now ? c with { State = CrlState.Unavailable } : c)];
        }
    }

    /// <summary>Records that a CRL was read and verified.</summary>
    public void AcceptCrl(
        string address, DateTimeOffset at, string authority, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        lock (_lock)
        {
            _crls[address] = new(
                address, _crls[address].Delta, CrlState.Valid, authority, at, thisUpdate, nextUpdate, null);
        }
    }

    /// <summary>Records that a CRL could not be read or was refused.</summary>
    public void FailCrl(string address, string problem)
    {
        lock (_lock)
        {
            var last = _crls[address];

            // The dates of the last verified CRL are kept: it is still the one in use.
            _crls[address] = last with
            {
                State = last.VerifiedAt is null ? CrlState.Unavailable : CrlState.NotRefreshed,
                Problem = problem,
            };
        }
    }

    /// <summary>Records a complete comparison with the records of the authority.</summary>
    public void AcceptRecords(DateTimeOffset at)
    {
        lock (_lock)
        {
            _records = new(at, null);
        }
    }

    /// <summary>Records that the comparison failed.</summary>
    public void FailRecords(string problem)
    {
        lock (_lock)
        {
            _records = new(_records?.ComparedAt, problem);
        }
    }
}

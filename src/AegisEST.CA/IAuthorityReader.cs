//===============================================================================================================
// Name        : IAuthorityReader.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reading of the records of an authority.
// Description : Interface used by the control program to find lost results and unknown certificates.
//===============================================================================================================

namespace AegisEST.CA;

/// <summary>Reads the records of an authority. Loaded by the control process. Every failure is an exception.</summary>
public interface IAuthorityReader
{
    /// <summary>Lists the requests received since a date, whatever their result. The list may start earlier.</summary>
    Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(DateTimeOffset since, CancellationToken cancellationToken);

    /// <summary>
    /// Lists the unexpired certificates issued since a date, or all of them. The list may start earlier.
    /// </summary>
    Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(
        DateTimeOffset? since, CancellationToken cancellationToken);

    /// <summary>Reads the result of one request.</summary>
    Task<AuthorityOutcome> ReadAsync(AuthorityRequestId id, CancellationToken cancellationToken);
}

/// <summary>State of a request in the records of the authority.</summary>
public enum AuthorityRecordState
{
    /// <summary>Waiting for a decision.</summary>
    Pending,

    /// <summary>A certificate was issued.</summary>
    Issued,

    /// <summary>A certificate was issued, then revoked.</summary>
    Revoked,

    /// <summary>Refused or failed.</summary>
    Refused,
}

/// <summary>A request in the records of the authority.</summary>
/// <param name="Request">Number of the request.</param>
/// <param name="State">State.</param>
/// <param name="Requester">Account that sent the request.</param>
public sealed record AuthorityRecord(AuthorityRequestId Request, AuthorityRecordState State, string Requester)
{
    /// <summary>Enrollment identifier, if the request came with one. Anyone can write one.</summary>
    public Guid? CorrelationId { get; init; }

    /// <summary>Profile, as the authority names it. This may be a number.</summary>
    public string? Template { get; init; }

    /// <summary>Serial number of the certificate, in hexadecimal.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>Common name of the certificate.</summary>
    public string? CommonName { get; init; }

    /// <summary>End of validity of the certificate.</summary>
    public DateTimeOffset? NotAfter { get; init; }
}

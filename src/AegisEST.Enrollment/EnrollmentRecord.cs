//===============================================================================================================
// Name        : EnrollmentRecord.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Enrollment or renewal, with its state.
// Description : What the database keeps of an approved request, from its submission to its result, and the
//               alerts for the operators.
//===============================================================================================================

using AegisEST.CA;
using AegisEST.Protocol;

namespace AegisEST.Enrollment;

/// <summary>State of an enrollment.</summary>
public enum EnrollmentState
{
    /// <summary>Approved. The gateway is contacting the authority.</summary>
    Submitting,

    /// <summary>The authority holds the request.</summary>
    Pending,

    /// <summary>The authority may have received the request, but its answer is not known.</summary>
    Unknown,

    /// <summary>The certificate was released.</summary>
    Issued,

    /// <summary>A certificate was issued but not released.</summary>
    Withheld,

    /// <summary>The authority refused the request.</summary>
    Denied,

    /// <summary>The authority did not receive the request.</summary>
    NotSubmitted,
}

/// <summary>An enrollment or a renewal that passed every check.</summary>
/// <param name="Id">Identifier.</param>
/// <param name="DeviceId">Device.</param>
/// <param name="Profile">Name of the profile.</param>
/// <param name="Operation">Enrollment or renewal.</param>
/// <param name="PublicKeyHash">SHA-256 hash of the public key, in hexadecimal.</param>
/// <param name="Request">PKCS #10 request, DER encoded.</param>
/// <param name="StartedAt">Date of the approval.</param>
public sealed record EnrollmentRecord(
    Guid Id,
    Guid DeviceId,
    string Profile,
    EstOperation Operation,
    string PublicKeyHash,
    byte[] Request,
    DateTimeOffset StartedAt)
{
    /// <summary>State.</summary>
    public EnrollmentState State { get; init; }

    /// <summary>Code that authenticated the request, for an enrollment.</summary>
    public Guid? CodeId { get; init; }

    /// <summary>Number given by the authority.</summary>
    public AuthorityRequestId? AuthorityRequest { get; init; }

    /// <summary>Certificate obtained, released or not.</summary>
    public string? CertificateThumbprint { get; init; }

    /// <summary>Date of the final result.</summary>
    public DateTimeOffset? CompletedAt { get; init; }

    /// <summary>Message of the authority or cause of the withholding, for operators only.</summary>
    public string? Detail { get; init; }

    /// <summary>Whether the result is still awaited.</summary>
    public bool InProgress => State is EnrollmentState.Submitting or EnrollmentState.Pending or EnrollmentState.Unknown;
}

/// <summary>Kind of alert.</summary>
public enum EnrollmentAlertKind
{
    /// <summary>A certificate was issued but may not be delivered.</summary>
    CertificateWithheld,

    /// <summary>
    /// The certificate starts too late: a device whose clock is slow would refuse it. The clock or the settings of
    /// the authority must be corrected.
    /// </summary>
    ValidityStartsTooLate,
}

/// <summary>Something an operator must look at.</summary>
/// <param name="Kind">Kind.</param>
/// <param name="EnrollmentId">Enrollment concerned.</param>
/// <param name="At">Date.</param>
/// <param name="Detail">Details, for operators only.</param>
public sealed record EnrollmentAlert(EnrollmentAlertKind Kind, Guid EnrollmentId, DateTimeOffset At, string? Detail);

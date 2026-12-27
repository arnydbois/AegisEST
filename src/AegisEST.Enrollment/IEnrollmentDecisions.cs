//===============================================================================================================
// Name        : IEnrollmentDecisions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Questions of the gateway, and their answers.
// Description : Interface implemented by EnrollmentService in the control program, and by RemoteDecisions in the
//               gateway. A decision is a type of its own, so that no case can be forgotten.
//===============================================================================================================

using System.Net;
using AegisEST.CA;
using AegisEST.Protocol;
using AegisEST.Security;

namespace AegisEST.Enrollment;

/// <summary>Decides on requests. Implemented by the control process and called by the gateway.</summary>
public interface IEnrollmentDecisions
{
    /// <summary>Finds the settings of a label, or of the default label if there is none.</summary>
    Task<EstLabelSettings?> GetLabelAsync(string? label, CancellationToken cancellationToken);

    /// <summary>
    /// Checks a request and records the intent to submit it. Nothing may be sent to the authority without an
    /// <see cref="EnrollmentDecision.Approved"/> decision.
    /// </summary>
    Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken cancellationToken);

    /// <summary>
    /// Records the answer of the authority, then checks the certificate and the device again. The gateway delivers
    /// a certificate only on <see cref="DeliveryDecision.Release"/>.
    /// </summary>
    Task<DeliveryDecision> CompleteAsync(
        Guid enrollmentId, AuthorityOutcome outcome, CancellationToken cancellationToken);
}

/// <summary>What the gateway must know about a label. None of it is confidential.</summary>
/// <param name="Authorities">Certificates of the accepted authorities, DER encoded, up to and including the root.</param>
/// <param name="RequestPolicy">Technical rules applied to requests.</param>
/// <param name="ChannelBindingRequired">Whether requests must carry a verified channel binding value.</param>
public sealed record EstLabelSettings(
    IReadOnlyList<byte[]> Authorities, RequestPolicy RequestPolicy, bool ChannelBindingRequired);

/// <summary>Name and code sent by a device. This is not a record, so that the code is never printed.</summary>
/// <param name="deviceName">Name of the device.</param>
/// <param name="code">Enrollment code.</param>
public sealed class EnrollmentCredentials(string deviceName, string code)
{
    /// <summary>Name of the device.</summary>
    public string DeviceName { get; } = deviceName;

    /// <summary>Enrollment code. It must not be logged or stored.</summary>
    public string Code { get; } = code;
}

/// <summary>A request received by the gateway.</summary>
/// <param name="Operation">Enrollment or renewal.</param>
/// <param name="Label">Label of the path, or <see langword="null"/>.</param>
/// <param name="Request">PKCS #10 request, DER encoded.</param>
/// <param name="Source">Address of the client.</param>
/// <param name="ChannelBinding">Result of the channel binding check made by the gateway.</param>
public sealed record EnrollmentAttempt(
    EstOperation Operation,
    string? Label,
    byte[] Request,
    IPAddress Source,
    ChannelBindingResult ChannelBinding)
{
    /// <summary>Credentials, if the client sent any.</summary>
    public EnrollmentCredentials? Credentials { get; init; }

    /// <summary>
    /// Certificate for which the client proved, during the TLS handshake, that it holds the private key.
    /// </summary>
    public byte[]? ClientCertificate { get; init; }
}

/// <summary>Decision taken before the authority is contacted.</summary>
public abstract record EnrollmentDecision
{
    private EnrollmentDecision()
    {
    }

    /// <summary>The gateway may contact the authority.</summary>
    /// <param name="EnrollmentId">Identifier to give back with the answer.</param>
    /// <param name="AuthorityProfile">Name of the profile at the authority.</param>
    /// <param name="PendingRequest">
    /// If set, the request was already submitted: the gateway must retrieve its result, not submit it again.
    /// </param>
    public sealed record Approved(
        Guid EnrollmentId, string AuthorityProfile, AuthorityRequestId? PendingRequest = null) : EnrollmentDecision;

    /// <summary>The same request is still being processed.</summary>
    /// <param name="RetryAfter">Delay to announce.</param>
    public sealed record Deferred(TimeSpan RetryAfter) : EnrollmentDecision;

    /// <summary>The same request has just succeeded, and its response may have been lost.</summary>
    /// <param name="Certificate">Certificate already issued, DER encoded.</param>
    public sealed record AlreadyIssued(byte[] Certificate) : EnrollmentDecision;

    /// <summary>The request is refused.</summary>
    /// <param name="Refusal">Reason and response.</param>
    public sealed record Refused(Refusal Refusal) : EnrollmentDecision;
}

/// <summary>Decision taken after the authority has answered.</summary>
public abstract record DeliveryDecision
{
    private DeliveryDecision()
    {
    }

    /// <summary>The certificate may be delivered.</summary>
    /// <param name="Certificate">Certificate, DER encoded.</param>
    public sealed record Release(byte[] Certificate) : DeliveryDecision;

    /// <summary>There is no result yet.</summary>
    /// <param name="RetryAfter">Delay to announce.</param>
    public sealed record Deferred(TimeSpan RetryAfter) : DeliveryDecision;

    /// <summary>Nothing may be delivered.</summary>
    /// <param name="Refusal">Reason and response.</param>
    public sealed record Refused(Refusal Refusal) : DeliveryDecision;
}

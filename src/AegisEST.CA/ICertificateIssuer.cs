//===============================================================================================================
// Name        : ICertificateIssuer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Submission of requests to an authority.
// Description : Interface used by the gateway, the only program that asks for certificates.
//===============================================================================================================

namespace AegisEST.CA;

/// <summary>Submits requests to an authority. Loaded by the gateway, with the request identity.</summary>
public interface ICertificateIssuer
{
    /// <summary>Submits a request without changing it.</summary>
    Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken);

    /// <summary>Asks for the result of a request that the authority had left pending.</summary>
    Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken);
}

/// <summary>Number that the authority gave to a request.</summary>
/// <param name="Value">Number, as text.</param>
public sealed record AuthorityRequestId(string Value);

/// <summary>A request approved by AegisEST.</summary>
/// <param name="Request">PKCS #10 request, DER encoded and unchanged.</param>
/// <param name="AuthorityProfile">Name of the profile at the authority, such as an AD CS template.</param>
/// <param name="CorrelationId">Enrollment identifier, used to find a submission again after a failure.</param>
public sealed record IssuanceRequest(byte[] Request, string AuthorityProfile, Guid CorrelationId);

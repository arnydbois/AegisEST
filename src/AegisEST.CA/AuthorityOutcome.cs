//===============================================================================================================
// Name        : AuthorityOutcome.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Possible answers of an authority.
// Description : Issued, pending, refused, or unavailable. The last one tells whether the authority may have
//               received the request, because it must then not be sent twice.
//===============================================================================================================

namespace AegisEST.CA;

/// <summary>Answer of an authority to a submission or a retrieval.</summary>
public abstract record AuthorityOutcome
{
    private AuthorityOutcome()
    {
    }

    /// <summary>The certificate was issued.</summary>
    /// <param name="Certificate">Certificate, DER encoded.</param>
    /// <param name="Request">Number of the request.</param>
    public sealed record Issued(byte[] Certificate, AuthorityRequestId Request) : AuthorityOutcome;

    /// <summary>The authority holds the request until someone decides.</summary>
    /// <param name="Request">Number of the request.</param>
    public sealed record Pending(AuthorityRequestId Request) : AuthorityOutcome;

    /// <summary>The authority refused the request.</summary>
    /// <param name="Reason">Message of the authority, for operators only. Never sent to the device.</param>
    public sealed record Denied(string Reason) : AuthorityOutcome;

    /// <summary>The authority did not answer. This is never a refusal.</summary>
    /// <param name="MayHaveBeenSubmitted">
    /// <see langword="false"/> only if the adapter is certain that the request did not reach the authority.
    /// Otherwise a certificate may exist, and the request must not be submitted a second time.
    /// </param>
    public sealed record Unavailable(bool MayHaveBeenSubmitted) : AuthorityOutcome;
}

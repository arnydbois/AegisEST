//===============================================================================================================
// Name        : Refusal.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reasons for a refusal, and what the device receives.
// Description : Gives the HTTP status and a text for each reason. The text never tells whether a device exists
//               or is banned: only the log does.
//===============================================================================================================

namespace AegisEST.Enrollment;

/// <summary>Reason for a refusal. For operators and the audit log only: it may reveal the state of a device.</summary>
public enum RefusalReason
{
    /// <summary>The label is not configured.</summary>
    UnknownLabel,

    /// <summary>The operation does not deliver certificates.</summary>
    UnsupportedOperation,

    /// <summary>The request cannot be read.</summary>
    MalformedRequest,

    /// <summary>The signature of the request is not valid.</summary>
    InvalidSignature,

    /// <summary>The channel binding value is missing, wrong or cannot be verified.</summary>
    ChannelBinding,

    /// <summary>The request does not follow the profile.</summary>
    PolicyViolation,

    /// <summary>No credentials were sent.</summary>
    CredentialsMissing,

    /// <summary>No certificate was presented for a renewal.</summary>
    CertificateMissing,

    /// <summary>Unknown device, or wrong, expired, used or cancelled code.</summary>
    CredentialsInvalid,

    /// <summary>Too many failed attempts.</summary>
    TooManyFailures,

    /// <summary>Too many certificates requested for this device and profile.</summary>
    TooManyCertificates,

    /// <summary>The code is being used by a request made with another key.</summary>
    CodeInUse,

    /// <summary>The device is disabled or banned, or no longer has the profile.</summary>
    DeviceNotAuthorized,

    /// <summary>The device must enroll again before it can renew.</summary>
    EnrollmentRequired,

    /// <summary>The device may not renew with this profile.</summary>
    RenewalNotAllowed,

    /// <summary>The certificate presented is unknown, expired, revoked, or belongs to another profile.</summary>
    CertificateNotAccepted,

    /// <summary>The revocation status of the certificate presented cannot be established.</summary>
    RevocationUnknown,

    /// <summary>The names requested are not those of the certificate or of the inventory.</summary>
    NamesNotAccepted,

    /// <summary>The key belongs to another device, was revoked, or may not be used again.</summary>
    KeyNotAccepted,

    /// <summary>The issuance is stopped for every device.</summary>
    IssuanceStopped,

    /// <summary>The authority refused the request.</summary>
    AuthorityDenied,

    /// <summary>The authority did not receive the request.</summary>
    AuthorityUnavailable,

    /// <summary>The certificate issued may not be delivered.</summary>
    CertificateWithheld,
}

/// <summary>A refusal and the response that the client receives.</summary>
/// <param name="Reason">Reason, never sent to the client.</param>
/// <param name="RetryAfter">Delay to announce, if a later attempt can succeed.</param>
public sealed record Refusal(RefusalReason Reason, TimeSpan? RetryAfter = null)
{
    /// <summary>HTTP status code.</summary>
    public int StatusCode => Reason switch
    {
        // 4xx: the client must change something. 5xx: the same request may succeed later.
        RefusalReason.MalformedRequest or RefusalReason.InvalidSignature or RefusalReason.ChannelBinding
            or RefusalReason.PolicyViolation => 400,
        RefusalReason.CredentialsMissing or RefusalReason.CredentialsInvalid => 401,
        RefusalReason.UnknownLabel or RefusalReason.UnsupportedOperation => 404,
        RefusalReason.TooManyFailures or RefusalReason.TooManyCertificates => 429,
        RefusalReason.CertificateWithheld => 500,

        // Not 403, which tells a client that its device is refused: a wrong setting of the authority would then look
        // like a ban of every device.
        RefusalReason.AuthorityDenied => 502,
        RefusalReason.RevocationUnknown or RefusalReason.AuthorityUnavailable or RefusalReason.IssuanceStopped => 503,
        _ => 403,
    };

    /// <summary>Text that is safe to send. It never tells whether a device exists, is disabled or is banned.</summary>
    public string ClientMessage => Reason switch
    {
        RefusalReason.UnknownLabel or RefusalReason.UnsupportedOperation => "Not found.",
        RefusalReason.MalformedRequest => "The certificate request cannot be read.",
        RefusalReason.InvalidSignature => "The signature of the certificate request is not valid.",
        RefusalReason.ChannelBinding =>
            "The channel binding value (challengePassword) is missing, wrong or cannot be verified.",
        RefusalReason.PolicyViolation => "The key, signature, attributes or extensions requested are not accepted.",
        RefusalReason.CredentialsMissing or RefusalReason.CredentialsInvalid => "Authentication is required.",
        RefusalReason.CertificateMissing => "A renewal requires the current certificate during the TLS handshake.",
        RefusalReason.TooManyFailures or RefusalReason.TooManyCertificates => "Too many requests. Try again later.",
        RefusalReason.CodeInUse => "Another request is being processed with this code.",
        RefusalReason.NamesNotAccepted => "The subject or alternative names requested are not accepted.",
        RefusalReason.KeyNotAccepted => "This key is not accepted. Generate a new key.",
        RefusalReason.AuthorityDenied => "The certification authority refused the request.",
        RefusalReason.RevocationUnknown or RefusalReason.AuthorityUnavailable or RefusalReason.IssuanceStopped =>
            "The service is temporarily unavailable. Try again later.",
        RefusalReason.CertificateWithheld => "The certificate cannot be delivered.",
        _ => "This request is not allowed.",
    };
}

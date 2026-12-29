//===============================================================================================================
// Name        : Problems.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Errors that the API can answer.
// Description : One place for the codes that programs and translations rely on (RFC 9457). A code never changes
//               once it is published.
//===============================================================================================================

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;

namespace AegisEST.API;

/// <summary>
/// Answers to what cannot be done. The code never changes, so that a program can rely on it and the web interface can
/// translate it. The title is for a person who reads the answer.
/// </summary>
internal static class Problems
{
    // What does not exist.
    public static ProblemHttpResult UnknownDevice => Create(404, "unknown-device", "This device does not exist.");

    public static ProblemHttpResult UnknownProfile => Create(404, "unknown-profile", "This profile does not exist.");

    public static ProblemHttpResult UnknownAuthorization =>
        Create(404, "unknown-authorization", "The device does not have this profile.");

    public static ProblemHttpResult UnknownCertificate => Create(
        404, "unknown-certificate", "This certificate is not in the list of unknown certificates, or was revoked.");

    // What the current state does not allow.
    public static ProblemHttpResult DeviceExists => Create(409, "device-exists", "A device already has this name.");

    public static ProblemHttpResult LabelInUse(string label, string profile) =>
        Create(409, "label-in-use", $"The label {label} already selects the profile {profile}.");

    public static ProblemHttpResult WrongState =>
        Create(409, "wrong-state", "The state of the device does not allow this.");

    public static ProblemHttpResult EnrollmentNotPossible => Create(
        409, "enrollment-not-possible", "The device is not authorized, or does not have this profile.");

    public static ProblemHttpResult CertificateInUse => Create(
        409, "certificate-in-use", "This certificate or its key already belongs to a device.");

    public static ProblemHttpResult RecordsNotRead => Create(
        409, "records-not-read",
        "The database was restored, and the records of the authority have not been read since.");

    // Settings.
    public static ProblemHttpResult SettingNotWorking(string reason) => Create(409, "setting-not-working", reason);

    // Services.
    public static ProblemHttpResult UnknownService =>
        Create(404, "unknown-service", "This service does not exist on this server.");

    public static ProblemHttpResult RestartNotPossible => Create(
        409, "restart-not-possible", "Windows does not allow AegisEST to restart this service. See the installation guide.");

    public static ProblemHttpResult RestartFailed => Create(
        503, "restart-failed", "The service did not restart. The log of the server gives the reason.");

    // Sign-in.
    public static ProblemHttpResult SignInRefused =>
        Create(401, "sign-in-refused", "The domain refused this name or this password.");

    public static ProblemHttpResult TooManyAttempts =>
        Create(429, "too-many-attempts", "Too many failed sign-ins. Try again in 15 minutes.");

    public static ProblemHttpResult WindowsNotUsed =>
        Create(409, "windows-not-used", "No Windows account has a role: a certificate is necessary.");

    // What another server prevents.
    public static ProblemHttpResult DomainUnavailable => Create(
        503, "domain-unavailable", "The domain could not check the password. The log of the server gives the reason.");

    public static ProblemHttpResult AuthorityUnavailable =>
        Create(503, "authority-unavailable", "The authority did not give the certificate. Try again later.");

    // What is wrong in the request itself.
    public static ProblemHttpResult Invalid(string title) => Create(400, "invalid-request", title);

    public static ProblemHttpResult HeaderMissing =>
        Create(400, "header-missing", $"The header {AdministrationHost.RequestHeader} is required to change anything.");

    /// <summary>Describes an answer that has no content of its own.</summary>
    public static ProblemHttpResult FromStatus(int status) => status switch
    {
        400 => Invalid("The request is not valid."),
        401 => Create(401, "authentication-required", "No accepted identity was given."),
        403 => Create(403, "not-allowed", "The caller does not have the necessary role."),
        404 => Create(404, "not-found", "This address does not exist."),
        405 => Create(405, "method-not-allowed", "This method does not exist for this address."),
        413 => Create(413, "request-too-large", "The request is too large."),
        415 => Create(415, "media-type-not-supported", "The content must be JSON."),
        >= 500 => Create(status, "internal-error", "The operation failed. The log of the server gives the reason."),
        _ => Create(status, "refused", "The request was refused."),
    };

    /// <summary>A Windows account was recognized, but in a way that another server could have relayed.</summary>
    public static ProblemHttpResult KerberosRequired => Create(
        403, "kerberos-required", "Windows used NTLM instead of Kerberos. Use the full name of the server.");

    /// <summary>Builds an answer in the standard format of problems (RFC 9457).</summary>
    private static ProblemHttpResult Create(int status, string code, string title) => TypedResults.Problem(
        statusCode: status, title: title, extensions: [new("code", code)]);
}

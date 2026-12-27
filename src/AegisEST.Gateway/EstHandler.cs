//===============================================================================================================
// Name        : EstHandler.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Answers the EST requests of the devices.
// Description : - Implements the HTTP side of RFC 7030 and RFC 8951: cacerts, csrattrs, simpleenroll and
//                 simplereenroll.
//               - Every decision is asked to the control program.
//               - Submits the approved requests to the authority, and has its answer recorded before it is
//                 delivered.
//===============================================================================================================

using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Protocol;
using AegisEST.Security;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;
using TlsBinding = AegisEST.Security.ChannelBinding;

namespace AegisEST.Gateway;

/// <summary>Answers every EST request (RFC 7030).</summary>
/// <param name="decisions">Control process.</param>
/// <param name="issuer">Authority.</param>
/// <param name="logger">Log. It never receives a code, an Authorization header or a request.</param>
public sealed partial class EstHandler(
    IEnrollmentDecisions decisions, ICertificateIssuer issuer, ILogger<EstHandler> logger)
{
    /// <summary>Time after which a device may try again when this program or the control process failed.</summary>
    private static readonly TimeSpan UnavailableRetry = TimeSpan.FromMinutes(1);

    /// <summary>Handles a request.</summary>
    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        try
        {
            await RouteAsync(context).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // The client left before anything was decided.
        }
        catch (BadHttpRequestException e)
        {
            await WriteErrorAsync(context, e.StatusCode, "The request body cannot be read.").ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Whatever fails here, the device gets no certificate and no internal detail.
        catch (Exception e)
#pragma warning restore CA1031
        {
            LogFailure(e);
            await WriteErrorAsync(
                context, StatusCodes.Status503ServiceUnavailable,
                "The service is temporarily unavailable. Try again later.", UnavailableRetry).ConfigureAwait(false);
        }
    }

    /// <summary>Sends a message, in base64 as RFC 8951 describes.</summary>
    private static Task WriteAsync(HttpContext context, string contentType, byte[] der)
    {
        var body = EstBase64.Encode(der);
        context.Response.ContentType = contentType;
        context.Response.ContentLength = body.Length;
        return context.Response.Body.WriteAsync(body, context.RequestAborted).AsTask();
    }

    /// <summary>Sends a short text that a person can read in the log of the device.</summary>
    private static async Task WriteErrorAsync(
        HttpContext context, int status, string message, TimeSpan? retryAfter = null)
    {
        // Part of a certificate may have been sent: closing the connection is the only way to say that it is not
        // complete.
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }

        context.Response.StatusCode = status;
        context.Response.ContentType = "text/plain; charset=utf-8";
        if (retryAfter is { } delay)
        {
            context.Response.Headers.RetryAfter =
                Math.Max(1, (long)Math.Ceiling(delay.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }

        await context.Response.WriteAsync(message + "\n", context.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>Reads the whole body.</summary>
    private static async Task<byte[]> ReadBodyAsync(HttpContext context)
    {
        // The server stops with an error at the size limit, whether or not the client announced a length.
        using var buffer = new MemoryStream();
        await context.Request.Body.CopyToAsync(buffer, context.RequestAborted).ConfigureAwait(false);
        return buffer.ToArray();
    }

    /// <summary>
    /// Reads the name and the code of the Authorization header. What cannot be read counts as missing.
    /// </summary>
    private static EnrollmentCredentials? ReadCredentials(string? header)
    {
        const string Scheme = "Basic ";
        if (header is null || !header.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            // The first colon ends the name (RFC 7617). This is why a device name cannot contain one.
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(header[Scheme.Length..].Trim()));
            var separator = text.IndexOf(':', StringComparison.Ordinal);
            return separator < 0 ? null : new(text[..separator], text[(separator + 1)..]);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Compares the value written in the request with this TLS connection.</summary>
    private static ChannelBindingResult CheckBinding(HttpContext context, byte[] request, EstLabelSettings label)
    {
        // A request that cannot be read is refused later, once the client is authenticated.
        if (!EstCertificationRequest.TryRead(request, out var parsed, out _))
        {
            return ChannelBindingResult.NotProvided;
        }

        // Only this process sees the connection, so the check is made here and its result is given to the control
        // process.
        var protocol = context.Features.Get<ITlsHandshakeFeature>()?.Protocol ?? SslProtocols.None;
        var value = protocol == SslProtocols.Tls12 && parsed.ChallengePassword is not null
            ? TlsUnique.Read(context.Features.Get<ISslStreamFeature>()?.SslStream.TransportContext
                .GetChannelBinding(ChannelBindingKind.Unique))
            : [];
        return TlsBinding.Check(protocol, value, parsed.ChallengePassword, label.ChannelBindingRequired);
    }

    /// <summary>
    /// Describes the expected request: the channel binding if it is required, the curves and the signature algorithms.
    /// </summary>
    private static byte[] EncodeAttributes(EstLabelSettings label)
    {
        var attributes = new CsrAttributes();
        if (label.ChannelBindingRequired)
        {
            attributes.RequireChannelBinding();
        }

        attributes.AddAttribute(Oids.EcPublicKey, [.. label.RequestPolicy.Curves]);
        foreach (var algorithm in label.RequestPolicy.SignatureAlgorithms)
        {
            attributes.AddOid(algorithm);
        }

        return attributes.Encode();
    }

    /// <summary>
    /// Finds the operation. The answers that need no identity are given here (RFC 7030, sections 4.1 and 4.5).
    /// </summary>
    private async Task RouteAsync(HttpContext context)
    {
        if (!EstPath.TryParse(context.Request.Path.Value, out var path))
        {
            await WriteErrorAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
            return;
        }

        var method = path.Operation is EstOperation.CaCerts or EstOperation.CsrAttrs
            ? HttpMethods.Get
            : HttpMethods.Post;
        if (context.Request.Method != method)
        {
            context.Response.Headers.Allow = method;
            await WriteErrorAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed.")
                .ConfigureAwait(false);
            return;
        }

        if (path.Operation is EstOperation.FullCmc or EstOperation.ServerKeyGen)
        {
            await WriteErrorAsync(context, StatusCodes.Status501NotImplemented, "This operation is not available.")
                .ConfigureAwait(false);
            return;
        }

        // An unknown label and an unknown operation have the same answer.
        var label = await decisions.GetLabelAsync(path.Label, context.RequestAborted).ConfigureAwait(false);
        if (label is null)
        {
            await WriteErrorAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
            return;
        }

        await (path.Operation switch
        {
            EstOperation.CaCerts =>
                WriteAsync(context, EstMediaTypes.CaCertificates, CertsOnlyMessage.Encode([.. label.Authorities])),
            EstOperation.CsrAttrs => WriteAsync(context, EstMediaTypes.CsrAttributes, EncodeAttributes(label)),
            _ => EnrollAsync(context, path, label),
        }).ConfigureAwait(false);
    }

    /// <summary>Handles an enrollment or a renewal: reads the request, asks for a decision, and follows it.</summary>
    private async Task EnrollAsync(HttpContext context, EstPath path, EstLabelSettings label)
    {
        if (!MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var type)
            || !type.MediaType.Equals(EstMediaTypes.Pkcs10, StringComparison.OrdinalIgnoreCase))
        {
            await WriteErrorAsync(
                context, StatusCodes.Status415UnsupportedMediaType, "The content type must be application/pkcs10.")
                .ConfigureAwait(false);
            return;
        }

        var body = await ReadBodyAsync(context).ConfigureAwait(false);
        if (!EstBase64.TryDecode(body, out var request))
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "The request body is not valid base64.")
                .ConfigureAwait(false);
            return;
        }

        // What was received is only described here. Whether it is acceptable is decided by the control process.
        var attempt = new EnrollmentAttempt(
            path.Operation,
            path.Label,
            request,
            context.Connection.RemoteIpAddress ?? IPAddress.None,
            CheckBinding(context, request, label))
        {
            // A code never replaces the certificate of a renewal.
            Credentials = path.Operation == EstOperation.SimpleEnroll
                ? ReadCredentials(context.Request.Headers.Authorization)
                : null,
            ClientCertificate = context.Connection.ClientCertificate?.RawData,
        };
        context.Response.Headers.CacheControl = "no-store";
        switch (await decisions.BeginAsync(attempt, context.RequestAborted).ConfigureAwait(false))
        {
            case EnrollmentDecision.Approved approved:
                await SubmitAsync(context, path, request, approved).ConfigureAwait(false);
                break;
            case EnrollmentDecision.AlreadyIssued issued:
                await DeliverAsync(context, issued.Certificate).ConfigureAwait(false);
                break;
            case EnrollmentDecision.Deferred deferred:
                await DeferAsync(context, deferred.RetryAfter).ConfigureAwait(false);
                break;
            case EnrollmentDecision.Refused refused:
                await RefuseAsync(context, path, refused.Refusal).ConfigureAwait(false);
                break;
        }
    }

    /// <summary>
    /// Contacts the authority for an approved request, then records its answer before anything is delivered.
    /// </summary>
    private async Task SubmitAsync(
        HttpContext context, EstPath path, byte[] request, EnrollmentDecision.Approved approved)
    {
        // From here on, the client may leave: the result must be recorded in any case.
        AuthorityOutcome outcome;
        try
        {
            outcome = await (approved.PendingRequest is { } pending
                ? issuer.RetrieveAsync(pending, CancellationToken.None)
                : issuer.SubmitAsync(
                    new(request, approved.AuthorityProfile, approved.EnrollmentId), CancellationToken.None))
                .ConfigureAwait(false);
        }
#pragma warning disable CA1031 // An unknown error means an unknown result, which must be recorded.
        catch (Exception e)
#pragma warning restore CA1031
        {
            LogFailure(e);
            outcome = new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true);
        }

        switch (await decisions.CompleteAsync(approved.EnrollmentId, outcome, CancellationToken.None)
            .ConfigureAwait(false))
        {
            case DeliveryDecision.Release release:
                await DeliverAsync(context, release.Certificate).ConfigureAwait(false);
                break;
            case DeliveryDecision.Deferred deferred:
                await DeferAsync(context, deferred.RetryAfter).ConfigureAwait(false);
                break;
            case DeliveryDecision.Refused refused:
                await RefuseAsync(context, path, refused.Refusal).ConfigureAwait(false);
                break;
        }
    }

    /// <summary>Sends a certificate (RFC 7030, section 4.2.3).</summary>
    private static Task DeliverAsync(HttpContext context, byte[] certificate) =>
        WriteAsync(context, EstMediaTypes.CertsOnly, CertsOnlyMessage.Encode([certificate]));

    /// <summary>Asks the device to come back later (RFC 7030, section 4.2.3).</summary>
    private static Task DeferAsync(HttpContext context, TimeSpan retryAfter) => WriteErrorAsync(
        context, StatusCodes.Status202Accepted, "The request is being processed. Repeat it later.", retryAfter);

    /// <summary>
    /// Refuses a request. The device receives a text that reveals nothing, and the log receives the reason.
    /// </summary>
    private Task RefuseAsync(HttpContext context, EstPath path, Refusal refusal)
    {
        LogRefusal(path.Operation, refusal.Reason, context.Connection.RemoteIpAddress);
        if (refusal.StatusCode == StatusCodes.Status401Unauthorized)
        {
            context.Response.Headers.WWWAuthenticate = "Basic realm=\"EST\", charset=\"UTF-8\"";
        }

        return WriteErrorAsync(context, refusal.StatusCode, refusal.ClientMessage, refusal.RetryAfter);
    }

    [LoggerMessage(EventId = 301, Level = LogLevel.Warning, Message = "{Operation} refused: {Reason}, from {Source}")]
    private partial void LogRefusal(EstOperation operation, RefusalReason reason, IPAddress? source);

    [LoggerMessage(EventId = 302, Level = LogLevel.Error, Message = "An EST request failed")]
    private partial void LogFailure(Exception exception);
}

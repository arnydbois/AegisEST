//===============================================================================================================
// Name        : DecisionsServer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Answers the questions of the gateway.
// Description : Side of the control program. Converts the messages of decisions.proto and calls the enrollment
//               decisions.
//===============================================================================================================

using System.Net;
using AegisEST.CA;
using AegisEST.Channel.Messages;
using AegisEST.Enrollment;
using AegisEST.Protocol;
using AegisEST.Security;
using Google.Protobuf;
using Grpc.Core;
using Outcome = AegisEST.Channel.Messages.CompleteRequest.OutcomeOneofCase;

namespace AegisEST.Channel;

/// <summary>Side of the control process: turns messages into calls to the enrollment decisions.</summary>
internal sealed class DecisionsServer(IEnrollmentDecisions decisions) : Decisions.DecisionsBase
{
    /// <summary>Gives the settings of a label. An empty answer means that it does not exist.</summary>
    public override async Task<LabelReply> GetLabel(LabelRequest request, ServerCallContext context)
    {
        var label = await decisions.GetLabelAsync(
            request.HasLabel ? request.Label : null, context.CancellationToken).ConfigureAwait(false);
        if (label is null)
        {
            return new();
        }

        return new()
        {
            Found = true,
            Authorities = { label.Authorities.Select(a => ByteString.CopyFrom(a)) },
            Curves = { label.RequestPolicy.Curves },
            SignatureAlgorithms = { label.RequestPolicy.SignatureAlgorithms },
            ExtendedKeyUsages = { label.RequestPolicy.ExtendedKeyUsages },
            ChannelBindingRequired = label.ChannelBindingRequired,
        };
    }

    /// <summary>Submits a request to the decisions. The request itself is only read there, never here.</summary>
    public override async Task<DecisionReply> Begin(BeginRequest request, ServerCallContext context)
    {
        var attempt = new EnrollmentAttempt(
            Enum.Parse<EstOperation>(request.Operation),
            request.HasLabel ? request.Label : null,
            request.Request.ToByteArray(),
            new IPAddress(request.Source.Span),
            Enum.Parse<ChannelBindingResult>(request.ChannelBinding))
        {
            Credentials = request.Credentials is { } c ? new(c.DeviceName, c.Code) : null,
            ClientCertificate = request.HasClientCertificate ? request.ClientCertificate.ToByteArray() : null,
        };
        return await decisions.BeginAsync(attempt, context.CancellationToken).ConfigureAwait(false) switch
        {
            EnrollmentDecision.Approved approved => new() { Approved = Convert(approved) },
            EnrollmentDecision.AlreadyIssued issued => new() { Certificate = ByteString.CopyFrom(issued.Certificate) },
            EnrollmentDecision.Deferred deferred => new() { RetryAfterMs = (long)deferred.RetryAfter.TotalMilliseconds },
            EnrollmentDecision.Refused refused => new() { Refused = Convert(refused.Refusal) },
            _ => throw new InvalidOperationException("Unknown decision."),
        };
    }

    /// <summary>Records the answer of the authority and tells what to deliver.</summary>
    public override async Task<DecisionReply> Complete(CompleteRequest request, ServerCallContext context)
    {
        AuthorityOutcome outcome = request.OutcomeCase switch
        {
            Outcome.Issued => new AuthorityOutcome.Issued(
                request.Issued.Certificate.ToByteArray(), new(request.Issued.Request)),
            Outcome.Pending => new AuthorityOutcome.Pending(new(request.Pending)),
            Outcome.Denied => new AuthorityOutcome.Denied(request.Denied),
            Outcome.Unavailable => new AuthorityOutcome.Unavailable(request.Unavailable.MayHaveBeenSubmitted),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Missing outcome.")),
        };

        // The result must be recorded even if the gateway stops waiting.
        var decision = await decisions.CompleteAsync(
            Guid.Parse(request.EnrollmentId), outcome, CancellationToken.None).ConfigureAwait(false);
        return decision switch
        {
            DeliveryDecision.Release release => new() { Certificate = ByteString.CopyFrom(release.Certificate) },
            DeliveryDecision.Deferred deferred => new() { RetryAfterMs = (long)deferred.RetryAfter.TotalMilliseconds },
            DeliveryDecision.Refused refused => new() { Refused = Convert(refused.Refusal) },
            _ => throw new InvalidOperationException("Unknown decision."),
        };
    }

    /// <summary>Writes an approval.</summary>
    private static Approved Convert(EnrollmentDecision.Approved approved)
    {
        var message = new Approved
        {
            EnrollmentId = approved.EnrollmentId.ToString(),
            AuthorityProfile = approved.AuthorityProfile,
        };
        if (approved.PendingRequest is { } pending)
        {
            message.PendingRequest = pending.Value;
        }

        return message;
    }

    /// <summary>Writes a refusal. The reason only goes to the log of the gateway, never to the device.</summary>
    private static Refused Convert(Refusal refusal)
    {
        var message = new Refused { Reason = refusal.Reason.ToString() };
        if (refusal.RetryAfter is { } delay)
        {
            message.RetryAfterMs = (long)delay.TotalMilliseconds;
        }

        return message;
    }
}

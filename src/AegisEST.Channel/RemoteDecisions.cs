//===============================================================================================================
// Name        : RemoteDecisions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Sends the questions of the gateway.
// Description : Side of the gateway. Converts the calls into messages of decisions.proto. An unknown answer is
//               an error, never an approval.
//===============================================================================================================

using AegisEST.CA;
using AegisEST.Channel.Messages;
using AegisEST.Enrollment;
using Google.Protobuf;
using Grpc.Net.Client;
using Decision = AegisEST.Channel.Messages.DecisionReply.DecisionOneofCase;

namespace AegisEST.Channel;

/// <summary>Side of the gateway: sends every question to the control process.</summary>
public sealed class RemoteDecisions : IEnrollmentDecisions, IDisposable
{
    private readonly GrpcChannel _channel;
    private readonly Decisions.DecisionsClient _client;
    private readonly TimeSpan _timeout;

    /// <summary>Prepares the connection. It is opened by the first question, and again after a failure.</summary>
    /// <param name="options">Address of the channel.</param>
    /// <param name="timeout">Longest wait for an answer.</param>
    public RemoteDecisions(ChannelOptions options, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(options);
        _timeout = timeout;

        // The address is never used: every connection goes through the local channel, whatever its name.
        _channel = GrpcChannel.ForAddress("http://control", new()
        {
            HttpHandler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectTimeout = TimeSpan.FromSeconds(5),
                ConnectCallback = async (_, cancellation) =>
                    await LocalTransport.ConnectAsync(options, cancellation).ConfigureAwait(false),
            },
            DisposeHttpClient = true,
            ThrowOperationCanceledOnCancellation = true,
            MaxReceiveMessageSize = LocalTransport.MaximumMessageSize,
        });
        _client = new(_channel);
    }

    /// <inheritdoc/>
    public async Task<EstLabelSettings?> GetLabelAsync(string? label, CancellationToken cancellationToken)
    {
        var request = new LabelRequest();
        if (label is not null)
        {
            request.Label = label;
        }

        var reply = await _client.GetLabelAsync(request, null, Deadline(), cancellationToken).ConfigureAwait(false);
        return !reply.Found ? null : new(
            [.. reply.Authorities.Select(a => a.ToByteArray())],
            new()
            {
                Curves = [.. reply.Curves],
                SignatureAlgorithms = [.. reply.SignatureAlgorithms],
                ExtendedKeyUsages = [.. reply.ExtendedKeyUsages],
            },
            reply.ChannelBindingRequired);
    }

    /// <inheritdoc/>
    public async Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        var request = new BeginRequest
        {
            Operation = attempt.Operation.ToString(),
            Request = ByteString.CopyFrom(attempt.Request),
            Source = ByteString.CopyFrom(attempt.Source.GetAddressBytes()),
            ChannelBinding = attempt.ChannelBinding.ToString(),
        };
        if (attempt.Label is not null)
        {
            request.Label = attempt.Label;
        }

        if (attempt.Credentials is { } credentials)
        {
            request.Credentials = new() { DeviceName = credentials.DeviceName, Code = credentials.Code };
        }

        if (attempt.ClientCertificate is { } certificate)
        {
            request.ClientCertificate = ByteString.CopyFrom(certificate);
        }

        // The answer has one case for each decision. An unknown one stops the request: nothing is delivered by default.
        var reply = await _client.BeginAsync(request, null, Deadline(), cancellationToken).ConfigureAwait(false);
        return reply.DecisionCase switch
        {
            Decision.Approved => new EnrollmentDecision.Approved(
                Guid.Parse(reply.Approved.EnrollmentId),
                reply.Approved.AuthorityProfile,
                reply.Approved.HasPendingRequest ? new(reply.Approved.PendingRequest) : null),
            Decision.Certificate => new EnrollmentDecision.AlreadyIssued(reply.Certificate.ToByteArray()),
            Decision.RetryAfterMs => new EnrollmentDecision.Deferred(TimeSpan.FromMilliseconds(reply.RetryAfterMs)),
            Decision.Refused => new EnrollmentDecision.Refused(Convert(reply.Refused)),
            _ => throw new InvalidDataException("The control process sent an unknown decision."),
        };
    }

    /// <inheritdoc/>
    public async Task<DeliveryDecision> CompleteAsync(
        Guid enrollmentId, AuthorityOutcome outcome, CancellationToken cancellationToken)
    {
        var request = new CompleteRequest { EnrollmentId = enrollmentId.ToString() };
        switch (outcome)
        {
            case AuthorityOutcome.Issued issued:
                request.Issued = new()
                {
                    Certificate = ByteString.CopyFrom(issued.Certificate),
                    Request = issued.Request.Value,
                };
                break;
            case AuthorityOutcome.Pending pending:
                request.Pending = pending.Request.Value;
                break;
            case AuthorityOutcome.Denied denied:
                request.Denied = denied.Reason;
                break;
            case AuthorityOutcome.Unavailable unavailable:
                request.Unavailable = new() { MayHaveBeenSubmitted = unavailable.MayHaveBeenSubmitted };
                break;
        }

        var reply = await _client.CompleteAsync(request, null, Deadline(), cancellationToken).ConfigureAwait(false);
        return reply.DecisionCase switch
        {
            Decision.Certificate => new DeliveryDecision.Release(reply.Certificate.ToByteArray()),
            Decision.RetryAfterMs => new DeliveryDecision.Deferred(TimeSpan.FromMilliseconds(reply.RetryAfterMs)),
            Decision.Refused => new DeliveryDecision.Refused(Convert(reply.Refused)),
            _ => throw new InvalidDataException("The control process sent an unknown decision."),
        };
    }

    /// <inheritdoc/>
    public void Dispose() => _channel.Dispose();

    /// <summary>Reads a refusal.</summary>
    private static Refusal Convert(Refused refused) => new(
        Enum.Parse<RefusalReason>(refused.Reason),
        refused.HasRetryAfterMs ? TimeSpan.FromMilliseconds(refused.RetryAfterMs) : null);

    /// <summary>Latest date for an answer. The gateway then says that the service is unavailable.</summary>
    private DateTime Deadline() => DateTime.UtcNow + _timeout;
}

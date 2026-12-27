//===============================================================================================================
// Name        : AdcsIssuer.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Submits requests to AD CS.
// Description : - Sends the request of the device unchanged, with the name of the template and the identifier of
//                 the enrollment.
//               - Tells a refusal from a failure, and a failure where nothing was sent from one whose result is
//                 unknown.
//               - Limits the number of calls at the same time.
//===============================================================================================================

using System.Globalization;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;

namespace AegisEST.CA.ADCS;

/// <summary>Submits requests to an AD CS authority, under the Windows account of the program.</summary>
public sealed partial class AdcsIssuer : ICertificateIssuer, IDisposable
{
    /// <summary>Name of the request attribute that carries the enrollment identifier.</summary>
    internal const string CorrelationAttribute = "AegisEstEnrollment";

    // Flags of certcli.h: the format of the text, and the kind of request.
    private const int Base64 = 0x1;
    private const int Pkcs10 = 0x100;

    /// <summary>Class of the request component (CertRequest).</summary>
    private const string RequestClass = "98AFF3F0-5524-11D0-8812-00A0C903B83C";

    private readonly string _config;
    private readonly Func<ICertRequest> _connect;
    private readonly ILogger _logger;

    // A call blocks its thread, possibly for a long time if the authority does not answer.
    private readonly SemaphoreSlim _calls = new(16);

    /// <summary>Prepares the adapter. The authority is not contacted.</summary>
    /// <param name="config">Authority, as <c>server\name of the authority</c>.</param>
    /// <param name="logger">Log.</param>
    [SupportedOSPlatform("windows")]
    public AdcsIssuer(string config, ILogger<AdcsIssuer> logger)
        : this(config, () => Adcs.Create<ICertRequest>(RequestClass), logger)
    {
    }

    internal AdcsIssuer(string config, Func<ICertRequest> connect, ILogger logger)
    {
        (_config, _connect, _logger) = (Adcs.CheckConfig(config), connect, logger);
    }

    /// <summary>What the authority did with a request (certcli.h).</summary>
    private enum Disposition
    {
        Incomplete = 0,
        Error = 1,
        Denied = 2,
        Issued = 3,
        IssuedOutOfBand = 4,
        UnderSubmission = 5,
    }

    /// <summary>Longest wait for a free call.</summary>
    internal TimeSpan QueueTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <inheritdoc/>
    public Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // Attributes are lines of text: a line break in the name of the template would add another attribute.
        if (request.AuthorityProfile.Any(char.IsControl))
        {
            LogTemplate();
            return Task.FromResult<AuthorityOutcome>(new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: false));
        }

        // The second attribute is ours. The authority stores it, which allows the control program to find a lost
        // result.
        var attributes = $"CertificateTemplate:{request.AuthorityProfile}\n{CorrelationAttribute}:{request.CorrelationId}";
        return CallAsync(
            com =>
            {
                var error = com.Submit(
                    Base64 | Pkcs10, Convert.ToBase64String(request.Request), attributes, _config, out var disposition);
                if (error < 0)
                {
                    LogFailure(_config, Adcs.Describe(error));
                    return new AuthorityOutcome.Unavailable(!IsConnectionRefused(error));
                }

                // Without its number, the request exists but cannot be followed: its result is unknown.
                return com.GetRequestId(out var id) < 0
                    ? new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true)
                    : Read(com, (Disposition)disposition, id);
            },
            cancellationToken);
    }

    /// <inheritdoc/>
    public Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(id);
        var number = int.Parse(id.Value, NumberStyles.None, CultureInfo.InvariantCulture);
        return CallAsync(
            com =>
            {
                var error = com.RetrievePending(number, _config, out var disposition);
                if (error < 0)
                {
                    LogFailure(_config, Adcs.Describe(error));
                    return new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true);
                }

                return Read(com, (Disposition)disposition, number);
            },
            cancellationToken);
    }

    /// <inheritdoc/>
    public void Dispose() => _calls.Dispose();

    /// <summary>
    /// Tells whether an error proves that the request did not reach the authority. Any other error, such as a
    /// connection lost during the call, leaves the result unknown.
    /// </summary>
    private static bool IsConnectionRefused(int error) => (uint)error is
        0x800706BA // RPC_S_SERVER_UNAVAILABLE
        or 0x800706BF // RPC_S_CALL_FAILED_DNE: the call did not execute
        or 0x800706D9 // EPT_S_NOT_REGISTERED
        or 0x80070005; // E_ACCESSDENIED

    /// <summary>Turns the state of a request into an answer that does not depend on AD CS.</summary>
    private static AuthorityOutcome Read(ICertRequest com, Disposition disposition, int number)
    {
        var id = new AuthorityRequestId(number.ToString(CultureInfo.InvariantCulture));
        switch (disposition)
        {
            case Disposition.Issued or Disposition.IssuedOutOfBand:
                // If the certificate cannot be read now, it exists all the same: it will be asked for again.
                return com.GetCertificate(Base64, out var certificate) >= 0 && certificate is not null
                    ? new AuthorityOutcome.Issued(Convert.FromBase64String(certificate), id)
                    : new AuthorityOutcome.Pending(id);
            case Disposition.UnderSubmission or Disposition.Incomplete:
                return new AuthorityOutcome.Pending(id);
            case Disposition.Denied or Disposition.Error:
                var message = com.GetDispositionMessage(out var text) >= 0 ? text?.Trim() : null;
                var status = com.GetLastStatus(out var code) >= 0 ? Adcs.Describe(code) : null;
                return new AuthorityOutcome.Denied($"Request {id.Value}: {message} {status}");
            default:
                return new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true);
        }
    }

    /// <summary>Makes a call, with a limit on the number of calls at the same time.</summary>
    private async Task<AuthorityOutcome> CallAsync(
        Func<ICertRequest, AuthorityOutcome> call, CancellationToken cancellationToken)
    {
        if (!await _calls.WaitAsync(QueueTimeout, cancellationToken).ConfigureAwait(false))
        {
            LogBusy(_config);
            return new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: false);
        }

        try
        {
            return await Adcs.CallAsync(_connect, call).ConfigureAwait(false);
        }
        finally
        {
            _calls.Release();
        }
    }

    [LoggerMessage(EventId = 201, Level = LogLevel.Error,
        Message = "The authority {Authority} did not process a call: {Error}")]
    private partial void LogFailure(string authority, string error);

    [LoggerMessage(EventId = 202, Level = LogLevel.Error,
        Message = "Too many calls to the authority {Authority} are waiting")]
    private partial void LogBusy(string authority);

    [LoggerMessage(EventId = 203, Level = LogLevel.Error,
        Message = "The name of the template contains a control character")]
    private partial void LogTemplate();
}

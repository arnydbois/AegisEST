using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;

namespace AegisEST.CA.ADCS;

/// <summary>Submits requests to an AD CS authority, under the Windows account of the program.</summary>
public sealed partial class AdcsIssuer : ICertificateIssuer, IDisposable
{
    /// <summary>Name of the request attribute that carries the enrollment identifier.</summary>
    internal const string CorrelationAttribute = "AegisEstEnrollment";

    private const int Base64 = 0x1;
    private const int Pkcs10 = 0x100;

    private static readonly Guid RequestClass = new("98AFF3F0-5524-11D0-8812-00A0C903B83C");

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
        : this(config, () => (ICertRequest)Activator.CreateInstance(Type.GetTypeFromCLSID(RequestClass)!)!, logger)
    {
    }

    internal AdcsIssuer(string config, Func<ICertRequest> connect, ILogger logger)
    {
        if (config?.Split('\\') is not [{ Length: > 0 }, { Length: > 0 }])
        {
            throw new InvalidDataException("The AD CS authority must be written as server\\name.");
        }

        (_config, _connect, _logger) = (config, connect, logger);
    }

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

        var attributes = $"CertificateTemplate:{request.AuthorityProfile}\n{CorrelationAttribute}:{request.CorrelationId}";
        return CallAsync(
            com =>
            {
                var error = com.Submit(
                    Base64 | Pkcs10, Convert.ToBase64String(request.Request), attributes, _config, out var disposition);
                if (error < 0)
                {
                    LogFailure(_config, Describe(error));
                    return new AuthorityOutcome.Unavailable(!IsConnectionRefused(error));
                }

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
                    LogFailure(_config, Describe(error));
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

    private static string Describe(int error) =>
        $"0x{error:X8} {Marshal.GetExceptionForHR(error, new IntPtr(-1))?.Message}";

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
                var status = com.GetLastStatus(out var code) >= 0 ? Describe(code) : null;
                return new AuthorityOutcome.Denied($"Request {id.Value}: {message} {status}");
            default:
                return new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: true);
        }
    }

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
            return await Task.Factory.StartNew(
                () =>
                {
                    var com = _connect();
                    try
                    {
                        return call(com);
                    }
                    finally
                    {
                        if (OperatingSystem.IsWindows() && Marshal.IsComObject(com))
                        {
                            Marshal.FinalReleaseComObject(com);
                        }
                    }
                },
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default).ConfigureAwait(false);
        }
        finally
        {
            _calls.Release();
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The authority {Authority} did not process a call: {Error}")]
    private partial void LogFailure(string authority, string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Too many calls to the authority {Authority} are waiting")]
    private partial void LogBusy(string authority);

    [LoggerMessage(Level = LogLevel.Error, Message = "The name of the template contains a control character")]
    private partial void LogTemplate();
}

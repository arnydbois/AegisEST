//===============================================================================================================
// Name        : SimulatedAuthority.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Authority of the test server, whose next answers are chosen by a command.
// Description : Issues with a disposable authority, holds or refuses the requests, takes its time, and publishes
//               its CRL in a file after each revocation.
//===============================================================================================================

using System.Collections.Concurrent;
using System.Globalization;
using AegisEST.CA;
using AegisEST.Tests.Unit;

namespace AegisEST.TestServer;

/// <summary>What the authority does with the requests.</summary>
internal enum Answer
{
    /// <summary>Issues the certificate, also for the requests that it held.</summary>
    Issue,

    /// <summary>Holds the requests. The client receives 202.</summary>
    Pending,

    /// <summary>Refuses them. The client receives 502.</summary>
    Deny,

    /// <summary>Does not answer. The client receives 503.</summary>
    Unavailable,

    /// <summary>Issues a certificate with another name, which AegisEST keeps. The client receives 500.</summary>
    Withhold,
}

/// <summary>Authority that issues, and revokes by itself.</summary>
/// <param name="crl">File that receives the CRL.</param>
internal sealed class SimulatedAuthority(string crl) : ICertificateIssuer, ICertificateRevoker, IDisposable
{
    private readonly LabAuthority _authority = new(TimeProvider.System);
    private readonly ConcurrentDictionary<string, byte[]> _held = new();
    private readonly List<byte[]> _revoked = [];
    private readonly Lock _lock = new();
    private int _requests;
    private int _crls;

    /// <summary>What to do with the next requests.</summary>
    public Answer Answer { get; set; }

    /// <summary>Time taken by each answer. A client that stops waiting loses a certificate that exists.</summary>
    public TimeSpan Delay { get; set; }

    /// <summary>Validity of the next certificates.</summary>
    public TimeSpan Validity { get; set; } = TimeSpan.FromDays(730);

    /// <summary>Number of requests received, also while their answer is delayed.</summary>
    public int Requests => Volatile.Read(ref _requests);

    /// <summary>Issuing authority, then root.</summary>
    public IReadOnlyList<byte[]> Chain => _authority.Chain;

    /// <inheritdoc/>
    public Task<AuthorityOutcome> SubmitAsync(IssuanceRequest request, CancellationToken cancellationToken)
    {
        var id = new AuthorityRequestId(Interlocked.Increment(ref _requests).ToString(CultureInfo.InvariantCulture));
        _held[id.Value] = request.Request;
        return RetrieveAsync(id, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<AuthorityOutcome> RetrieveAsync(AuthorityRequestId id, CancellationToken cancellationToken)
    {
        await Task.Delay(Delay, cancellationToken).ConfigureAwait(false);
        switch (Answer)
        {
            case Answer.Pending:
                return new AuthorityOutcome.Pending(id);
            case Answer.Deny:
                return new AuthorityOutcome.Denied("Refused by the simulated authority");
            case Answer.Unavailable:
                return new AuthorityOutcome.Unavailable(MayHaveBeenSubmitted: false);
            default:
                return Issue(_held[id.Value], Answer == Answer.Withhold ? "CN=withheld.example.com" : null, id);
        }
    }

    /// <summary>Issues a certificate, with another name than the one of the request if it is given.</summary>
    public AuthorityOutcome.Issued Issue(byte[] request, string? subject = null, AuthorityRequestId? id = null)
    {
        lock (_lock)
        {
            // The start is set back, as AD CS does, unless the certificate would then be expired at once.
            _authority.Backdating = Validity > TimeSpan.FromHours(1) ? TimeSpan.FromMinutes(10) : TimeSpan.Zero;
            _authority.Validity = Validity;
            _authority.Subject = subject;
            var issued = _authority.Issue(request);
            return id is null ? issued : issued with { Request = id };
        }
    }

    /// <inheritdoc/>
    public Task<string?> RevokeAsync(byte[] certificate, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (!_revoked.Any(r => r.AsSpan().SequenceEqual(certificate)))
            {
                _revoked.Add(certificate);
            }
        }

        Publish();
        return Task.FromResult<string?>(null);
    }

    /// <summary>Writes the CRL. It is renamed once complete, because the control program may be reading it.</summary>
    public void Publish()
    {
        lock (_lock)
        {
            File.WriteAllBytes(crl + ".new", _authority.Crl(++_crls, [.. _revoked]));
            File.Move(crl + ".new", crl, overwrite: true);
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _authority.Dispose();
}

using System.Net;
using AegisEST.Audit;
using AegisEST.Inventory;

namespace AegisEST.Enrollment;

/// <summary>
/// Records the refusals in the audit log. Anyone can send requests, so a refusal that repeats itself is recorded once
/// for each failure window.
/// </summary>
internal sealed class RefusalJournal(TimeProvider clock, EnrollmentSettings settings)
{
    private const int CleanupThreshold = 1000;

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Source, RefusalReason Reason, Guid? Device), DateTimeOffset> _recorded = [];

    public void Record(
        IEnrollmentSession session, IPAddress address, RefusalReason reason, Device? device, bool authenticated,
        string? profile)
    {
        var source = FailureLimiter.Normalize(address);
        if (!IsNew(source, reason, device?.Id))
        {
            return;
        }

        // The name sent by an unknown client is not recorded: it may be a code typed in the wrong field.
        session.Record(new(
            clock.GetUtcNow(), new(AuditAuthorKind.Device, authenticated ? device?.Name : null),
            AuditAction.CertificateRequested, AuditResult.Refused)
        {
            Source = source,
            Device = device?.Name,
            Profile = profile,
            Detail = reason.ToString(),
        });
    }

    private bool IsNew(string source, RefusalReason reason, Guid? device)
    {
        switch (reason)
        {
            // HTTP clients often send a first request without credentials.
            case RefusalReason.CredentialsMissing:
                return false;

            // Their number is already limited.
            case RefusalReason.CredentialsInvalid:
                return true;
        }

        var now = clock.GetUtcNow();
        lock (_lock)
        {
            if (_recorded.Count >= CleanupThreshold)
            {
                foreach (var (key, date) in _recorded.ToList())
                {
                    if (now >= date + settings.FailureWindow)
                    {
                        _recorded.Remove(key);
                    }
                }
            }

            if (_recorded.TryGetValue((source, reason, device), out var last) && now < last + settings.FailureWindow)
            {
                return false;
            }

            _recorded[(source, reason, device)] = now;
            return true;
        }
    }
}

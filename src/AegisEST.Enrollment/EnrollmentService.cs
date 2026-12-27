using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Inventory;
using AegisEST.Protocol;
using AegisEST.Security;

namespace AegisEST.Enrollment;

/// <summary>Takes every enrollment and renewal decision.</summary>
/// <param name="store">Database.</param>
/// <param name="revocation">Last verified CRL.</param>
/// <param name="clock">Clock.</param>
/// <param name="settings">Durations and limits.</param>
public sealed class EnrollmentService(
    IEnrollmentStore store, IRevocationStatus revocation, TimeProvider clock, EnrollmentSettings settings)
    : IEnrollmentDecisions
{
    private static readonly TimeSpan Day = TimeSpan.FromHours(24);

    private readonly FailureLimiter _failures = new(clock, settings);
    private readonly RefusalJournal _refusals = new(clock, settings);

    /// <summary>
    /// Opens enrollment for a device and returns the code. Any earlier code of the device for this profile is
    /// cancelled. Returns <see langword="null"/> if the device is not authorized or does not have the profile.
    /// </summary>
    public Task<string?> OpenEnrollmentAsync(
        Guid deviceId, string profile, AuditAuthor author, CancellationToken cancellationToken) =>
        store.TransactAsync(
            session =>
            {
                if (session.FindDevice(deviceId) is not { State: DeviceState.Authorized } device
                    || session.FindDeviceProfile(deviceId, profile) is null)
                {
                    return null;
                }

                foreach (var previous in session.ListCodes(deviceId, profile)
                    .Where(c => c.State is EnrollmentCodeState.Open or EnrollmentCodeState.Reserved))
                {
                    session.Save(previous with { State = EnrollmentCodeState.Cancelled });
                }

                var (code, text) = EnrollmentCode.Create(
                    deviceId, profile, clock.GetUtcNow() + settings.CodeValidity);
                session.Save(code);
                session.Record(new(clock.GetUtcNow(), author, AuditAction.EnrollmentOpened, AuditResult.Success)
                {
                    Device = device.Name,
                    Profile = profile,
                });
                return text;
            },
            cancellationToken);

    /// <inheritdoc/>
    public Task<EstLabelSettings?> GetLabelAsync(string? label, CancellationToken cancellationToken) =>
        store.TransactAsync(
            session => session.FindProfileByLabel(label) is { } profile
                ? new EstLabelSettings(profile.Authorities, profile.RequestPolicy, profile.ChannelBindingRequired)
                : null,
            cancellationToken);

    /// <inheritdoc/>
    public Task<EnrollmentDecision> BeginAsync(EnrollmentAttempt attempt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        return store.TransactAsync(session => Begin(session, attempt), cancellationToken);
    }

    /// <inheritdoc/>
    public Task<DeliveryDecision> CompleteAsync(
        Guid enrollmentId, AuthorityOutcome outcome, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        return store.TransactAsync(session => Complete(session, enrollmentId, outcome), cancellationToken);
    }

    /// <summary>
    /// Records that the authority never received a request whose answer was lost, so that the device can ask again.
    /// Does nothing if the answer came in the meantime.
    /// </summary>
    public Task<bool> AbandonAsync(Guid enrollmentId, CancellationToken cancellationToken) => store.TransactAsync(
        session =>
        {
            if (session.FindEnrollment(enrollmentId) is not
                { State: EnrollmentState.Submitting or EnrollmentState.Unknown } enrollment)
            {
                return false;
            }

            var now = clock.GetUtcNow();
            session.Save(enrollment with { State = EnrollmentState.NotSubmitted, CompletedAt = now });
            ReopenCode(session, enrollment);
            RecordAnswer(session, enrollment, AuditResult.Failed, now, "The authority never received it");
            return true;
        },
        cancellationToken);

    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value));

    private static EnrollmentDecision.Refused Refuse(RefusalReason reason, TimeSpan? retryAfter = null) =>
        new(new Refusal(reason, retryAfter));

    private static DeliveryDecision.Refused Withhold(RefusalReason reason, TimeSpan? retryAfter = null) =>
        new(new Refusal(reason, retryAfter));

    /// <summary>Checks that the device may still use the profile. Used before and after the authority answers.</summary>
    private static RefusalReason? CheckDevice(Device? device, DeviceProfile? allowed, EstOperation operation) =>
        device is not { State: DeviceState.Authorized } || allowed is null ? RefusalReason.DeviceNotAuthorized
        : operation != EstOperation.SimpleReenroll ? null
        : device.EnrollmentRequired ? RefusalReason.EnrollmentRequired
        : allowed.RenewalAllowed ? null
        : RefusalReason.RenewalNotAllowed;

    private static bool AreNamesAllowed(EstCertificationRequest request, DeviceProfile allowed) =>
        allowed.Subjects.Any(s => SubjectName.AreEqual(s, request.Subject))
        && request.AlternativeNames.All(n => allowed.AlternativeNames.Any(a => a.AsSpan().SequenceEqual(n)));

    private EnrollmentDecision Begin(IEnrollmentSession session, EnrollmentAttempt attempt)
    {
        var decision = Begin(session, attempt, out var profile, out var device, out var authenticated);
        if (decision is EnrollmentDecision.Refused { Refusal.Reason: var reason })
        {
            _refusals.Record(session, attempt.Source, reason, device, authenticated, profile?.Name);
        }

        return decision;
    }

    private EnrollmentDecision Begin(
        IEnrollmentSession session, EnrollmentAttempt attempt,
        out CertificateProfile? profile, out Device? device, out bool authenticated)
    {
        profile = null;
        device = null;
        authenticated = false;
        if (attempt.Operation is not (EstOperation.SimpleEnroll or EstOperation.SimpleReenroll))
        {
            return Refuse(RefusalReason.UnsupportedOperation);
        }

        profile = session.FindProfileByLabel(attempt.Label);
        if (profile is null)
        {
            return Refuse(RefusalReason.UnknownLabel);
        }

        // Authentication comes first, so that an unknown client learns nothing from the other checks.
        EnrollmentCode? code = null;
        X509Certificate2? current = null;
        RefusalReason? refusal;
        if (attempt.Operation == EstOperation.SimpleEnroll)
        {
            refusal = AuthenticateWithCode(session, attempt, profile, out device, out code);
        }
        else
        {
            refusal = AuthenticateWithCertificate(session, attempt, profile, out device, out current);
        }

        using (current)
        {
            if (refusal is { } reason)
            {
                return Refuse(reason, reason switch
                {
                    RefusalReason.TooManyFailures => settings.FailureWindow,
                    RefusalReason.RevocationUnknown => settings.BusyRetry,
                    _ => null,
                });
            }

            authenticated = true;
            var allowed = session.FindDeviceProfile(device!.Id, profile.Name);
            return CheckDevice(device, allowed, attempt.Operation) is { } blocked ? Refuse(blocked)
                : session.FindIssuanceStop() is not null ? Refuse(RefusalReason.IssuanceStopped, settings.StoppedRetry)
                : Decide(session, attempt, profile, device, allowed!, code, current);
        }
    }

    private EnrollmentDecision Decide(
        IEnrollmentSession session,
        EnrollmentAttempt attempt,
        CertificateProfile profile,
        Device device,
        DeviceProfile allowed,
        EnrollmentCode? code,
        X509Certificate2? current)
    {
        if (!EstCertificationRequest.TryRead(attempt.Request, out var request, out var error))
        {
            return Refuse(error == RequestReadError.InvalidSignature
                ? RefusalReason.InvalidSignature
                : RefusalReason.MalformedRequest);
        }

        if (attempt.ChannelBinding != ChannelBindingResult.Verified
            && (attempt.ChannelBinding != ChannelBindingResult.NotProvided || profile.ChannelBindingRequired))
        {
            return Refuse(RefusalReason.ChannelBinding);
        }

        if (profile.RequestPolicy.Check(request).Count > 0)
        {
            return Refuse(RefusalReason.PolicyViolation);
        }

        if ((current is not null && RequestPolicy.CheckRenewal(request, current).Count > 0)
            || !AreNamesAllowed(request, allowed))
        {
            return Refuse(RefusalReason.NamesNotAccepted);
        }

        // From here on, the client is recognized by its key: a request that is signed again has other bytes.
        var key = Hash(request.PublicKeyInfo);
        var now = clock.GetUtcNow();
        var sameKey = session.ListEnrollments(key);
        if (sameKey.Any(e => e.InProgress && e.DeviceId != device.Id))
        {
            return Refuse(RefusalReason.KeyNotAccepted);
        }

        var same = sameKey
            .Where(e => e.DeviceId == device.Id && e.Profile == profile.Name && e.Operation == attempt.Operation)
            .OrderByDescending(e => e.StartedAt)
            .ToList();
        if (FindRepeated(session, same, code, now) is { } issued)
        {
            return new EnrollmentDecision.AlreadyIssued(issued.Der);
        }

        if (code is { State: EnrollmentCodeState.Consumed })
        {
            return Refuse(RefusalReason.CredentialsInvalid);
        }

        if (code is { State: EnrollmentCodeState.Reserved } && code.PublicKeyHash != key)
        {
            return Refuse(RefusalReason.CodeInUse);
        }

        if (same.Find(e => e.InProgress) is { } started)
        {
            return Resume(session, started, code, profile);
        }

        if (sameKey.Any(e => e.InProgress) || !IsKeyAllowed(session, key, device, profile, current, now))
        {
            return Refuse(RefusalReason.KeyNotAccepted);
        }

        var recent = session.ListEnrollments(device.Id, profile.Name, now - Day)
            .Where(e => e.State is not (EnrollmentState.Denied or EnrollmentState.NotSubmitted))
            .ToList();
        if (recent.Count >= settings.CertificatesPerDay)
        {
            return Refuse(RefusalReason.TooManyCertificates, recent.Min(e => e.StartedAt) + Day - now);
        }

        if (code is not null)
        {
            session.Save(code with { State = EnrollmentCodeState.Reserved, PublicKeyHash = key });
        }

        var enrollment = new EnrollmentRecord(
            Guid.NewGuid(), device.Id, profile.Name, attempt.Operation, key, request.Der, now)
        {
            CodeId = code?.Id,
        };
        session.Save(enrollment);
        session.Record(new(
            now, new(AuditAuthorKind.Device, device.Name), AuditAction.CertificateRequested, AuditResult.Success)
        {
            Source = FailureLimiter.Normalize(attempt.Source),
            Device = device.Name,
            Profile = profile.Name,
            OperationId = enrollment.Id,
            Detail = attempt.Operation.ToString(),
        });
        return new EnrollmentDecision.Approved(enrollment.Id, profile.AuthorityProfile);
    }

    private RefusalReason? AuthenticateWithCode(
        IEnrollmentSession session,
        EnrollmentAttempt attempt,
        CertificateProfile profile,
        out Device? device,
        out EnrollmentCode? code)
    {
        device = null;
        code = null;
        if (attempt.Credentials is not { } credentials)
        {
            // Not counted as a failure: HTTP clients often send a first request without credentials.
            return RefusalReason.CredentialsMissing;
        }

        if (_failures.IsLimited(attempt.Source, credentials.DeviceName))
        {
            return RefusalReason.TooManyFailures;
        }

        device = session.FindDevice(credentials.DeviceName);
        if (device is not null)
        {
            var now = clock.GetUtcNow();
            code = session.ListCodes(device.Id, profile.Name).FirstOrDefault(c =>
                c.Matches(credentials.Code)
                && c.State != EnrollmentCodeState.Cancelled
                && (c.State != EnrollmentCodeState.Open || now < c.ExpiresAt));
        }

        if (code is not null)
        {
            return null;
        }

        _failures.Add(attempt.Source, credentials.DeviceName);
        return RefusalReason.CredentialsInvalid;
    }

    private RefusalReason? AuthenticateWithCertificate(
        IEnrollmentSession session,
        EnrollmentAttempt attempt,
        CertificateProfile profile,
        out Device? device,
        out X509Certificate2? certificate)
    {
        device = null;
        certificate = null;
        if (attempt.ClientCertificate is not { } der)
        {
            return RefusalReason.CertificateMissing;
        }

        // The certificate is loaded only if the inventory already holds the same bytes.
        if (session.FindCertificate(Hash(der)) is not { } known)
        {
            return RefusalReason.CertificateNotAccepted;
        }

        device = session.FindDevice(known.DeviceId);
        if (known.State is not (CertificateState.Active or CertificateState.Replaced) || known.Profile != profile.Name)
        {
            return RefusalReason.CertificateNotAccepted;
        }

        certificate = X509CertificateLoader.LoadCertificate(known.Der);
        if (!CertificateCheck.IsTrusted(certificate, profile, clock.GetUtcNow()))
        {
            return RefusalReason.CertificateNotAccepted;
        }

        return revocation.Check(certificate) switch
        {
            RevocationAnswer.Good when device is not null => null,
            RevocationAnswer.Unknown => RefusalReason.RevocationUnknown,
            _ => RefusalReason.CertificateNotAccepted,
        };
    }

    /// <summary>Finds the certificate of a request that has just succeeded, in case its response was lost.</summary>
    private CertificateRecord? FindRepeated(
        IEnrollmentSession session, List<EnrollmentRecord> same, EnrollmentCode? code, DateTimeOffset now)
    {
        if (same is not [{ State: EnrollmentState.Issued, CompletedAt: { } completed } last, ..]
            || last.CodeId != code?.Id
            || now >= completed + settings.RepeatWindow)
        {
            return null;
        }

        var certificate = session.FindCertificate(last.CertificateThumbprint!);
        return certificate is { State: CertificateState.Active } ? certificate : null;
    }

    private EnrollmentDecision Resume(
        IEnrollmentSession session, EnrollmentRecord started, EnrollmentCode? code, CertificateProfile profile)
    {
        // The operator may have opened enrollment again while the authority was holding the request.
        if (code is { State: EnrollmentCodeState.Open })
        {
            session.Save(code with { State = EnrollmentCodeState.Reserved, PublicKeyHash = started.PublicKeyHash });
            session.Save(started with { CodeId = code.Id });
        }

        return started.State == EnrollmentState.Pending
            ? new EnrollmentDecision.Approved(started.Id, profile.AuthorityProfile, started.AuthorityRequest)
            : new EnrollmentDecision.Deferred(settings.BusyRetry);
    }

    private static bool IsKeyAllowed(
        IEnrollmentSession session,
        string key,
        Device device,
        CertificateProfile profile,
        X509Certificate2? current,
        DateTimeOffset now)
    {
        if (session.FindKey(key) is not { } known)
        {
            return true;
        }

        return known.DeviceId == device.Id
            && profile.KeyReuse == KeyReuse.AllowedUntilAge
            && now < known.FirstCertifiedAt + profile.MaximumKeyAge
            && (current is null || Hash(current.PublicKey.ExportSubjectPublicKeyInfo()) == key)
            && !session.ListCertificates(device.Id).Any(c =>
                c.PublicKeyHash == key && c.State is CertificateState.Revoking or CertificateState.Revoked);
    }

    private DeliveryDecision Complete(IEnrollmentSession session, Guid enrollmentId, AuthorityOutcome outcome)
    {
        var enrollment = session.FindEnrollment(enrollmentId)
            ?? throw new ArgumentException("Unknown enrollment.", nameof(enrollmentId));
        if (!enrollment.InProgress)
        {
            return Repeat(session, enrollment, outcome);
        }

        var now = clock.GetUtcNow();
        switch (outcome)
        {
            case AuthorityOutcome.Issued issued:
                return Deliver(session, enrollment with { AuthorityRequest = issued.Request }, issued.Certificate, now);

            case AuthorityOutcome.Pending pending:
                if (enrollment.State != EnrollmentState.Pending)
                {
                    RecordAnswer(session, enrollment, AuditResult.Pending, now);
                }

                session.Save(enrollment with
                {
                    State = EnrollmentState.Pending,
                    AuthorityRequest = pending.Request,
                });
                return new DeliveryDecision.Deferred(settings.PendingRetry);

            case AuthorityOutcome.Denied denied:
                session.Save(enrollment with
                {
                    State = EnrollmentState.Denied,
                    CompletedAt = now,
                    Detail = denied.Reason,
                });
                ReopenCode(session, enrollment);
                RecordAnswer(session, enrollment, AuditResult.Refused, now, denied.Reason);
                return Withhold(RefusalReason.AuthorityDenied);

            // A request that the authority already holds stays pending: only the retrieval failed.
            case AuthorityOutcome.Unavailable when enrollment.State == EnrollmentState.Pending:
                return new DeliveryDecision.Deferred(settings.PendingRetry);

            case AuthorityOutcome.Unavailable { MayHaveBeenSubmitted: false }
                when enrollment.State == EnrollmentState.Submitting:
                session.Save(enrollment with { State = EnrollmentState.NotSubmitted, CompletedAt = now });
                ReopenCode(session, enrollment);
                RecordAnswer(
                    session, enrollment, AuditResult.Failed, now, nameof(RefusalReason.AuthorityUnavailable));
                return Withhold(RefusalReason.AuthorityUnavailable, settings.BusyRetry);

            default:
                if (enrollment.State != EnrollmentState.Unknown)
                {
                    RecordAnswer(
                        session, enrollment, AuditResult.Pending, now, "The authority may have received it");
                }

                session.Save(enrollment with { State = EnrollmentState.Unknown });
                return new DeliveryDecision.Deferred(settings.BusyRetry);
        }
    }

    /// <summary>Handles a result that was already recorded, for example by a retry that ran at the same time.</summary>
    private static DeliveryDecision Repeat(
        IEnrollmentSession session, EnrollmentRecord enrollment, AuthorityOutcome outcome)
    {
        if (enrollment.State != EnrollmentState.Issued
            || outcome is not AuthorityOutcome.Issued issued
            || Hash(issued.Certificate) != enrollment.CertificateThumbprint)
        {
            throw new InvalidOperationException("This enrollment already has another result.");
        }

        var refusal = CheckDevice(
            session.FindDevice(enrollment.DeviceId),
            session.FindDeviceProfile(enrollment.DeviceId, enrollment.Profile),
            enrollment.Operation);
        return refusal is { } reason ? Withhold(reason)
            : session.FindCertificate(enrollment.CertificateThumbprint) is { State: CertificateState.Active }
                ? new DeliveryDecision.Release(issued.Certificate)
                : Withhold(RefusalReason.CertificateWithheld);
    }

    private DeliveryDecision Deliver(
        IEnrollmentSession session, EnrollmentRecord enrollment, byte[] der, DateTimeOffset now)
    {
        var device = session.FindDevice(enrollment.DeviceId);
        var refusal = CheckDevice(
            device, session.FindDeviceProfile(enrollment.DeviceId, enrollment.Profile), enrollment.Operation);
        if (session.FindCertificate(Hash(der)) is not null)
        {
            // The existing entry must keep its owner and its state.
            return WithholdCertificate(session, enrollment, null, refusal, "certificate already known", now);
        }

        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException)
        {
            return WithholdCertificate(session, enrollment, null, refusal, "unreadable certificate", now);
        }

        using (certificate)
        {
            var record = new CertificateRecord(
                Hash(der), der, enrollment.DeviceId, enrollment.Profile,
                Hash(certificate.PublicKey.ExportSubjectPublicKeyInfo()),
                certificate.NotBefore.ToUniversalTime(), certificate.NotAfter.ToUniversalTime(),
                CertificateState.Active);
            var code = session.ListCodes(enrollment.DeviceId, enrollment.Profile)
                .FirstOrDefault(c => c.Id == enrollment.CodeId);
            var cause = refusal is not null ? "device no longer authorized"
                : enrollment.CodeId is not null && code is not { State: EnrollmentCodeState.Reserved } ? "code cancelled"
                : FindDifference(session, enrollment, certificate, now);
            if (cause is not null)
            {
                return WithholdCertificate(session, enrollment, record, refusal, cause, now);
            }

            foreach (var previous in session.ListCertificates(enrollment.DeviceId)
                .Where(c => c.Profile == enrollment.Profile && c.State == CertificateState.Active))
            {
                session.Save(previous with { State = CertificateState.Replaced });
            }

            session.Save(record);
            if (session.FindKey(record.PublicKeyHash) is null)
            {
                session.Save(new DeviceKey(record.PublicKeyHash, enrollment.DeviceId, now));
            }

            if (code is not null)
            {
                session.Save(code with { State = EnrollmentCodeState.Consumed });
                session.Save(device! with { EnrollmentRequired = false });
            }

            if (record.NotBefore > now - settings.ValidityMargin)
            {
                session.Add(new(EnrollmentAlertKind.ValidityStartsTooLate, enrollment.Id, now, null));
            }

            session.Save(enrollment with
            {
                State = EnrollmentState.Issued,
                CertificateThumbprint = record.Thumbprint,
                CompletedAt = now,
            });
            RecordAnswer(session, enrollment, AuditResult.Success, now, certificate: certificate);
            return new DeliveryDecision.Release(der);
        }
    }

    private static string? FindDifference(
        IEnrollmentSession session, EnrollmentRecord enrollment, X509Certificate2 certificate, DateTimeOffset now)
    {
        // The request was read successfully before it was stored.
        EstCertificationRequest.TryRead(enrollment.Request, out var request, out _);
        return session.FindProfile(enrollment.Profile) is { } profile
            ? CertificateCheck.FindDifference(certificate, request!, profile, now)
            : "profile removed";
    }

    private static DeliveryDecision.Refused WithholdCertificate(
        IEnrollmentSession session,
        EnrollmentRecord enrollment,
        CertificateRecord? certificate,
        RefusalReason? refusal,
        string cause,
        DateTimeOffset now)
    {
        if (certificate is not null)
        {
            session.Save(certificate with { State = CertificateState.Withheld });
        }

        ReopenCode(session, enrollment);
        session.Save(enrollment with
        {
            State = EnrollmentState.Withheld,
            CertificateThumbprint = certificate?.Thumbprint,
            CompletedAt = now,
            Detail = cause,
        });
        session.Add(new(EnrollmentAlertKind.CertificateWithheld, enrollment.Id, now, cause));
        using var parsed = certificate is null ? null : X509CertificateLoader.LoadCertificate(certificate.Der);
        RecordAnswer(session, enrollment, AuditResult.Failed, now, $"Withheld: {cause}", parsed);
        return Withhold(refusal ?? RefusalReason.CertificateWithheld);
    }

    private static void RecordAnswer(
        IEnrollmentSession session,
        EnrollmentRecord enrollment,
        AuditResult result,
        DateTimeOffset now,
        string? detail = null,
        X509Certificate2? certificate = null)
    {
        var device = session.FindDevice(enrollment.DeviceId)!.Name;
        session.Record(new(now, new(AuditAuthorKind.Device, device), AuditAction.CertificateIssued, result)
        {
            Device = device,
            Profile = enrollment.Profile,
            SerialNumber = certificate?.SerialNumber,
            OperationId = enrollment.Id,
            Detail = detail,
        });
    }

    private static void ReopenCode(IEnrollmentSession session, EnrollmentRecord enrollment)
    {
        var code = session.ListCodes(enrollment.DeviceId, enrollment.Profile)
            .FirstOrDefault(c => c.Id == enrollment.CodeId && c.State == EnrollmentCodeState.Reserved);
        if (code is not null)
        {
            session.Save(code with { State = EnrollmentCodeState.Open, PublicKeyHash = null });
        }
    }
}

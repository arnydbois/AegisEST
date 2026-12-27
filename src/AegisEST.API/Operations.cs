//===============================================================================================================
// Name        : Operations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : List of the operations of the API, and those on the life of a device.
// Description : - Declares each address with its role.
//               - Codes, bans, reinstatements, and devices disabled for a time.
//               - Emergency stop of the issuance.
//               - Supervision: late renewals, unknown certificates, state of the authority, audit log.
//===============================================================================================================

using System.Text.Json;
using AegisEST.Audit;
using AegisEST.CA;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace AegisEST.API;

/// <summary>Operations of the API. The address of each one begins with its version.</summary>
internal sealed partial class Operations(
    SqliteStore store, EnrollmentService enrollments, AuthorityMonitor monitor, IAuthorityReader? records,
    TimeProvider clock, ILogger<Operations> logger)
{
    /// <summary>Most devices or events in one answer.</summary>
    private const int LongestPage = 500;

    /// <summary>Longest reason, in characters. It is written in the audit log, which is never shortened.</summary>
    private const int LongestReason = 500;

    /// <summary>
    /// Adds the operations. Any role can use them, except those of the second group: an operation that is added without
    /// thinking about it is still never open to everyone.
    /// </summary>
    public void Map(RouteGroupBuilder api)
    {
        // These errors are possible everywhere, so the description gives them once.
        foreach (var status in new[] { 400, 401, 403, 500 })
        {
            api.ProducesProblem(status);
        }

        // Reading: any role.
        api.MapGet("/me", Me).WithName("getCaller").WithTags("Caller")
            .WithSummary("Gives the name and roles of the caller.");
        api.MapGet("/devices", ListDevicesAsync).WithName("listDevices").WithTags("Devices")
            .WithSummary("Lists the devices by name.");
        api.MapGet("/devices/{name}", FindDeviceAsync).WithName("getDevice").WithTags("Devices").ProducesProblem(404)
            .WithSummary("Gives a device and its certificates.");
        api.MapGet("/devices/{name}/profiles", ListAuthorizationsAsync).WithName("listAuthorizations")
            .WithTags("Devices").ProducesProblem(404).WithSummary("Gives what a device may request.");
        api.MapGet("/profiles", ListProfilesAsync).WithName("listProfiles").WithTags("Profiles")
            .WithSummary("Lists the profiles by name.");
        api.MapGet("/profiles/{name}", FindProfileAsync).WithName("getProfile").WithTags("Profiles")
            .ProducesProblem(404).WithSummary("Gives a profile.");
        api.MapGet("/late-renewals", ListLateRenewalsAsync).WithName("listLateRenewals").WithTags("Supervision")
            .WithSummary("Lists the certificates that should have been renewed.");
        api.MapGet("/unknown-certificates", ListUnknownCertificatesAsync).WithName("listUnknownCertificates")
            .WithTags("Supervision").WithSummary("Lists the certificates that AegisEST should know but does not.");
        api.MapGet("/authority-status", GetAuthorityStatusAsync).WithName("getAuthorityStatus")
            .WithTags("Supervision")
            .WithSummary("Gives the state of the CRLs, of the exchanges with the authority and of the revocations.");
        api.MapGet("/audit-events", ListAuditEventsAsync).WithName("listAuditEvents").WithTags("Supervision")
            .ProducesProblem(404).WithSummary("Reads the audit log from the end.");

        api.MapGet("/issuance", GetIssuanceAsync).WithName("getIssuance").WithTags("Issuance")
            .WithSummary("Tells whether certificates are issued.");

        // In an emergency, either role is enough to stop.
        api.MapPost("/issuance/stop", StopIssuanceAsync).WithName("stopIssuance").WithTags("Issuance")
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Operator), nameof(Role.Administrator)))
            .WithSummary("Refuses every enrollment and renewal. Bans and revocations go on. Can be repeated.");
        api.MapPost("/issuance/resume", ResumeIssuanceAsync).WithName("resumeIssuance").WithTags("Issuance")
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Administrator)))
            .ProducesProblem(409)
            .WithSummary("Accepts enrollments and renewals again. Can be repeated.");

        // Changes on one device: the operators only. An administrator does not manage the devices.
        var operate = api.MapGroup("/devices/{name}").WithTags("Devices").ProducesProblem(404)
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Operator)));
        operate.MapPost("/enrollments", OpenEnrollmentAsync).WithName("openEnrollment").ProducesProblem(409)
            .WithSummary("Creates a code to enroll a device. The previous code is cancelled.");
        operate.MapPost("/ban", BanAsync).WithName("banDevice")
            .WithSummary("Refuses a device and has its certificates revoked. Can be repeated.");
        operate.MapPost("/reinstate", ReinstateAsync).WithName("reinstateDevice").ProducesProblem(409)
            .WithSummary("Lifts a ban. The device must enroll again.");
        operate.MapPost("/disable", DisableAsync).WithName("disableDevice").ProducesProblem(409)
            .WithSummary("Refuses a device for a time.");
        operate.MapPost("/enable", EnableAsync).WithName("enableDevice").ProducesProblem(409)
            .WithSummary("Accepts a disabled device again.");
        operate.MapPost("/certificates", LinkCertificateAsync).WithName("linkCertificate").ProducesProblem(409)
            .ProducesProblem(503)
            .WithSummary("Links an unknown certificate to a device. A ban then revokes it, but it cannot be renewed.");
        operate.MapPut("/profiles/{profile}", SaveAuthorizationAsync).WithName("saveAuthorization")
            .Produces<DeviceAuthorization>()
            .WithSummary("Sets what a device may request with a profile.");
        operate.MapDelete("/profiles/{profile}", RemoveAuthorizationAsync).WithName("removeAuthorization").Produces(204)
            .WithSummary("Removes a profile from a device. Its certificates are not revoked, but it cannot renew them.");

        // Additions of devices, also for the operators.
        var add = api.MapGroup("/devices").WithTags("Devices")
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Operator)));
        add.MapPost("", AddDeviceAsync).WithName("addDevice").Produces<DeviceView>(201)
            .ProducesProblem(409).WithSummary("Adds a device.");
        add.MapPost("/import", ImportDevicesAsync).WithName("importDevices").Produces<DeviceImportResult>()
            .WithMetadata(new RequestSizeLimitAttribute(LongestImport)).ProducesProblem(413)
            .WithSummary("Adds or changes devices, all or none. The state of an existing device does not change.");

        // A profile decides what every device may receive: the administrators only.
        api.MapPut("/profiles/{name}", SaveProfileAsync).WithName("saveProfile").WithTags("Profiles")
            .Produces<ProfileView>().Produces<ProfileView>(201)
            .RequireAuthorization(p => p.RequireRole(nameof(Role.Administrator))).ProducesProblem(409)
            .WithSummary("Creates or replaces a profile, labels included.");
    }

    /// <summary>Writes a state as in the answers.</summary>
    internal static string Write(DeviceState state) => JsonNamingPolicy.CamelCase.ConvertName(state.ToString());

    /// <summary>Tells the caller how the program knows it.</summary>
    private static CallerView Me(HttpContext context) => new(context.User.Identity!.Name!, context.User.Roles());

    /// <summary>Author of the changes, for the audit log: the caller and the address it connects from.</summary>
    private static AuditAuthor Author(HttpContext context) => new(AuditAuthorKind.Operator, context.User.Identity!.Name)
    {
        Address = context.Connection.RemoteIpAddress?.ToString(),
    };

    /// <summary>Checks the length of a page.</summary>
    private static ProblemHttpResult? CheckLimit(int limit) => limit is >= 1 and <= LongestPage
        ? null
        : Problems.Invalid($"The limit must be between 1 and {LongestPage}.");

    /// <summary>Checks the reason of a decision that affects the devices.</summary>
    private static ProblemHttpResult? CheckReason(string reason) =>
        string.IsNullOrWhiteSpace(reason) || reason.Length > LongestReason
            ? Problems.Invalid($"A reason is required, of {LongestReason} characters at most.")
            : null;

    /// <summary>Lists the devices by page, with an optional filter on the name and the state.</summary>
    private async Task<Results<Ok<DevicePage>, ProblemHttpResult>> ListDevicesAsync(
        CancellationToken cancellationToken, string? after = null, string? search = null, string? state = null,
        int limit = 100)
    {
        if (CheckLimit(limit) is { } problem)
        {
            return problem;
        }

        DeviceState? expected = Enum.GetValues<DeviceState>().Cast<DeviceState?>().FirstOrDefault(s => Write(s!.Value) == state);
        if (state is not null && expected is null)
        {
            return Problems.Invalid("This state does not exist.");
        }

        var (devices, total) = await store.ChangeAsync(
            s => s.ListDevices(after, limit, search, expected), cancellationToken).ConfigureAwait(false);
        return TypedResults.Ok(new DevicePage([.. devices.Select(DeviceItem.From)], total));
    }

    /// <summary>Gives one device.</summary>
    private async Task<Results<Ok<DeviceView>, ProblemHttpResult>> FindDeviceAsync(
        string name, CancellationToken cancellationToken) =>
        await store.ChangeAsync(s => s.FindDevice(name) is { } device ? Show(s, device) : null, cancellationToken)
            .ConfigureAwait(false) is { } found
            ? TypedResults.Ok(found)
            : Problems.UnknownDevice;

    /// <summary>Lists the certificates that should have been renewed, computed from their dates at each call.</summary>
    private async Task<Ok<IReadOnlyList<LateRenewal>>> ListLateRenewalsAsync(CancellationToken cancellationToken) =>
        TypedResults.Ok(await store.ChangeAsync<IReadOnlyList<LateRenewal>>(
            s => [.. RenewalMonitor.FindLate(s.ListActiveCertificates(), clock.GetUtcNow())
                .Select(c => new LateRenewal(s.FindDevice(c.DeviceId)!.Name, c.Profile, c.NotAfter))],
            cancellationToken).ConfigureAwait(false));

    /// <summary>Lists the certificates found at the authority that were not issued through AegisEST.</summary>
    private async Task<Ok<IReadOnlyList<UnknownCertificateView>>> ListUnknownCertificatesAsync(
        CancellationToken cancellationToken) =>
        TypedResults.Ok(await store.ChangeAsync<IReadOnlyList<UnknownCertificateView>>(
            s => [.. s.ListUnknownCertificates(clock.GetUtcNow()).Select(UnknownCertificateView.From)],
            cancellationToken).ConfigureAwait(false));

    /// <summary>Tells whether the issuance is stopped.</summary>
    private async Task<Ok<IssuanceView>> GetIssuanceAsync(CancellationToken cancellationToken) =>
        TypedResults.Ok(IssuanceView.From(
            await store.ChangeAsync(s => s.FindIssuanceStop(), cancellationToken).ConfigureAwait(false)));

    /// <summary>Stops the issuance for every device.</summary>
    private async Task<Results<Ok<IssuanceView>, ProblemHttpResult>> StopIssuanceAsync(
        IssuanceStopRequest request, HttpContext context, CancellationToken cancellationToken)
    {
        if (CheckReason(request.Reason) is { } problem)
        {
            return problem;
        }

        return TypedResults.Ok(IssuanceView.From(await store.ChangeAsync(
            s => IssuanceControl.Stop(s, request.Reason, Author(context), clock.GetUtcNow()), cancellationToken)
            .ConfigureAwait(false)));
    }

    /// <summary>Resumes the issuance.</summary>
    private Task<Results<Ok<IssuanceView>, ProblemHttpResult>> ResumeIssuanceAsync(
        HttpContext context, CancellationToken cancellationToken) =>
        store.ChangeAsync<Results<Ok<IssuanceView>, ProblemHttpResult>>(
            s =>
            {
                // Only the command, on the server, can do without the records.
                if (s.FindIssuanceStop() is { Restore: RestoreState.RecordsNotRead })
                {
                    return Problems.RecordsNotRead;
                }

                IssuanceControl.Resume(s, Author(context), clock.GetUtcNow());
                return TypedResults.Ok(IssuanceView.From(null));
            },
            cancellationToken);

    /// <summary>Gathers what the program remembers of the authority and what the database still has to do.</summary>
    private async Task<Ok<AuthorityStatus>> GetAuthorityStatusAsync(CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        var revocations = await store.ChangeAsync<IReadOnlyList<UnfinishedRevocation>>(
            s => [.. s.ListUnfinishedRevocations(now)
                .Select(c => UnfinishedRevocation.From(s.FindDevice(c.DeviceId)!.Name, c))
                .OrderBy(r => r.Device, StringComparer.Ordinal)],
            cancellationToken).ConfigureAwait(false);
        return TypedResults.Ok(new AuthorityStatus(
            monitor.ListCrls(now), monitor.CanRevoke, monitor.Records, revocations));
    }

    /// <summary>Reads the audit log from its end, for all the devices or one of them.</summary>
    private async Task<Results<Ok<AuditPage>, ProblemHttpResult>> ListAuditEventsAsync(
        CancellationToken cancellationToken, string? device = null, long? before = null, int limit = 100)
    {
        if (CheckLimit(limit) is { } problem)
        {
            return problem;
        }

        var events = await store.ChangeAsync(
            s => device is null ? s.ListAuditEvents(null, limit, before)
                : s.FindDevice(device) is { } found ? s.ListAuditEvents(found.Name, limit, before)
                : null,
            cancellationToken).ConfigureAwait(false);

        // The database gives the last events in the order of their numbers. The most recent one is shown first.
        return events is null
            ? Problems.UnknownDevice
            : TypedResults.Ok(new AuditPage([.. events.Reverse().Select(AuditEventView.From)]));
    }

    /// <summary>Creates a code and gives it, the only time it can be read.</summary>
    private async Task<Results<Created<EnrollmentOpened>, ProblemHttpResult>> OpenEnrollmentAsync(
        string name, EnrollmentRequest request, HttpContext context, CancellationToken cancellationToken)
    {
        var device = await store.ChangeAsync(s => s.FindDevice(name), cancellationToken).ConfigureAwait(false);
        if (device is null)
        {
            return Problems.UnknownDevice;
        }

        var code = await enrollments.OpenEnrollmentAsync(device.Id, request.Profile, Author(context), cancellationToken)
            .ConfigureAwait(false);
        if (code is null)
        {
            return Problems.EnrollmentNotPossible;
        }

        // The date comes from the stored code, so that the answer says exactly what will be applied.
        var end = await store.ChangeAsync(
            s => s.ListCodes(device.Id, request.Profile).First(c => c.Matches(code)).ExpiresAt, cancellationToken)
            .ConfigureAwait(false);
        return TypedResults.Created((string?)null, new EnrollmentOpened(device.Name, code, end));
    }

    /// <summary>Bans a device and tells how many certificates are to be revoked.</summary>
    private async Task<Results<Ok<BanView>, ProblemHttpResult>> BanAsync(
        string name, BanRequest request, HttpContext context, CancellationToken cancellationToken)
    {
        if (CheckReason(request.Reason) is { } problem)
        {
            return problem;
        }

        var count = await store.ChangeAsync<int?>(
            s => s.FindDevice(name) is { } device
                ? DeviceLifecycle.Ban(s, device.Id, request.Reason, Author(context), clock.GetUtcNow())
                : null,
            cancellationToken).ConfigureAwait(false);
        return count is { } certificates ? TypedResults.Ok(new BanView(certificates)) : Problems.UnknownDevice;
    }

    /// <summary>Lifts a ban.</summary>
    private Task<Results<Ok<DeviceView>, ProblemHttpResult>> ReinstateAsync(
        string name, HttpContext context, CancellationToken cancellationToken) =>
        ChangeAsync(name, DeviceState.Banned, DeviceLifecycle.Reinstate, context, cancellationToken);

    /// <summary>Refuses a device for a time.</summary>
    private Task<Results<Ok<DeviceView>, ProblemHttpResult>> DisableAsync(
        string name, HttpContext context, CancellationToken cancellationToken) =>
        ChangeAsync(name, DeviceState.Authorized, DeviceLifecycle.Disable, context, cancellationToken);

    /// <summary>Accepts a disabled device again.</summary>
    private Task<Results<Ok<DeviceView>, ProblemHttpResult>> EnableAsync(
        string name, HttpContext context, CancellationToken cancellationToken) =>
        ChangeAsync(name, DeviceState.Disabled, DeviceLifecycle.Enable, context, cancellationToken);

    /// <summary>Changes the state of a device, only from the state that the operation expects.</summary>
    private async Task<Results<Ok<DeviceView>, ProblemHttpResult>> ChangeAsync(
        string name, DeviceState expected, Action<IEnrollmentSession, Guid, AuditAuthor, DateTimeOffset> change,
        HttpContext context, CancellationToken cancellationToken)
    {
        var (exists, changed) = await store.ChangeAsync(
            s =>
            {
                if (s.FindDevice(name) is not { } device)
                {
                    return (false, (DeviceView?)null);
                }

                // Checked in the transaction: someone else may have changed the device since the page was shown.
                if (device.State != expected)
                {
                    return (true, null);
                }

                change(s, device.Id, Author(context), clock.GetUtcNow());
                return (true, Show(s, s.FindDevice(name)!));
            },
            cancellationToken).ConfigureAwait(false);
        return changed is not null ? TypedResults.Ok(changed) : exists ? Problems.WrongState : Problems.UnknownDevice;
    }

    /// <summary>Gives a device with its open codes and its certificates, the most recent first.</summary>
    private DeviceView Show(StorageSession session, Device device) => new(
        device.Name, device.State, device.StateReason, device.EnrollmentRequired,
        [.. session.ListDeviceProfiles(device.Id).Select(p => p.Profile)],
        [.. session.ListCodes(device.Id)
            .Where(c => c.State is EnrollmentCodeState.Open or EnrollmentCodeState.Reserved
                && c.ExpiresAt > clock.GetUtcNow())
            .OrderBy(c => c.Profile, StringComparer.Ordinal).Select(c => new OpenEnrollment(c.Profile, c.ExpiresAt))],
        [.. session.ListCertificates(device.Id).OrderByDescending(c => c.NotBefore).Select(CertificateView.From)]);
}

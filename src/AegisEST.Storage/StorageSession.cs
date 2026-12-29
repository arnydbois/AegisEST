//===============================================================================================================
// Name        : StorageSession.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads and writes of a transaction.
// Description : Converts the rows into the types of the other modules, which know nothing of the database.
//===============================================================================================================

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using Microsoft.EntityFrameworkCore;

namespace AegisEST.Storage;

/// <summary>Reads and writes inside one transaction. Each write is visible to the reads that follow.</summary>
public sealed class StorageSession : IEnrollmentSession
{
    // An unknown member would mean a rule that this version cannot apply, so it is an error.
    private static readonly JsonSerializerOptions Json = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly StorageContext _context;

    internal StorageSession(StorageContext context) => _context = context;

    // For tests.
    internal StorageContext Context => _context;

    /// <inheritdoc/>
    public CertificateProfile? FindProfileByLabel(string? label) =>
        _context.Labels.Find(label ?? "") is { } row ? FindProfile(row.Profile) : null;

    /// <inheritdoc/>
    public CertificateProfile? FindProfile(string name) => _context.Profiles.Find(name) is { } row
        ? JsonSerializer.Deserialize<CertificateProfile>(row.Definition, Json)
        : null;

    /// <summary>Lists the profiles by name.</summary>
    public IReadOnlyList<CertificateProfile> ListProfiles() =>
        [.. _context.Profiles.OrderBy(p => p.Name).Select(p => p.Name).AsEnumerable().Select(n => FindProfile(n)!)];

    /// <summary>
    /// Lists the labels that select a profile, in alphabetical order. <see langword="null"/> is the default label.
    /// </summary>
    public IReadOnlyList<string?> ListLabels(string profile) =>
        [.. _context.Labels.Where(l => l.Profile == profile).OrderBy(l => l.Label).Select(l => l.Label).AsEnumerable()
            .Select(l => l.Length == 0 ? null : l)];

    /// <summary>Lists the certificates of the authorities accepted by at least one profile.</summary>
    public IReadOnlyList<byte[]> ListAuthorities() =>
        [.. _context.Profiles.Select(p => p.Definition).AsEnumerable()
            .SelectMany(d => JsonSerializer.Deserialize<CertificateProfile>(d, Json)!.Authorities)
            .DistinctBy(System.Convert.ToHexString)];

    /// <inheritdoc/>
    public Device? FindDevice(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var normalized = name.ToUpperInvariant();
        return Convert(_context.Devices.SingleOrDefault(d => d.NormalizedName == normalized));
    }

    /// <inheritdoc/>
    public Device? FindDevice(Guid id) => Convert(_context.Devices.Find(id));

    /// <inheritdoc/>
    public DeviceProfile? FindDeviceProfile(Guid deviceId, string profile) =>
        _context.DeviceProfiles.Find(deviceId, profile) is { } row ? Convert(row) : null;

    /// <inheritdoc/>
    public IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId, string profile) =>
        [.. _context.Codes.Where(c => c.DeviceId == deviceId && c.Profile == profile).AsEnumerable().Select(Convert)];

    /// <inheritdoc/>
    public IReadOnlyList<EnrollmentCode> ListCodes(Guid deviceId) =>
        [.. _context.Codes.Where(c => c.DeviceId == deviceId).AsEnumerable().Select(Convert)];

    /// <inheritdoc/>
    public EnrollmentRecord? FindEnrollment(Guid id) =>
        _context.Enrollments.Find(id) is { } row ? Convert(row) : null;

    /// <inheritdoc/>
    public IReadOnlyList<EnrollmentRecord> ListEnrollments(string publicKeyHash) =>
        [.. _context.Enrollments.Where(e => e.PublicKeyHash == publicKeyHash).AsEnumerable().Select(Convert)];

    /// <inheritdoc/>
    public IReadOnlyList<EnrollmentRecord> ListEnrollments(Guid deviceId, string profile, DateTimeOffset after) =>
        [.. _context.Enrollments
            .Where(e => e.DeviceId == deviceId && e.Profile == profile && e.StartedAt > after)
            .AsEnumerable().Select(Convert)];

    /// <inheritdoc/>
    public CertificateRecord? FindCertificate(string thumbprint) =>
        _context.Certificates.Find(thumbprint) is { } row ? Convert(row) : null;

    /// <inheritdoc/>
    public IReadOnlyList<CertificateRecord> ListCertificates(Guid deviceId) =>
        [.. _context.Certificates.Where(c => c.DeviceId == deviceId).AsEnumerable().Select(Convert)];

    /// <summary>Lists the current certificates of every device, for the search of late renewals.</summary>
    public IReadOnlyList<CertificateRecord> ListActiveCertificates() =>
        [.. _context.Certificates.Where(c => c.State == CertificateState.Active).AsEnumerable().Select(Convert)];

    /// <summary>
    /// Lists the unexpired certificates that are to be revoked, or that are revoked but not yet seen in a CRL.
    /// </summary>
    public IReadOnlyList<CertificateRecord> ListUnfinishedRevocations(DateTimeOffset now) =>
        [.. _context.Certificates
            .Where(c => c.NotAfter > now
                && (c.State == CertificateState.Revoking || c.State == CertificateState.Withheld
                    || (c.State == CertificateState.Revoked && c.PublishedAt == null)))
            .AsEnumerable().Select(Convert)];

    /// <inheritdoc/>
    public DeviceKey? FindKey(string publicKeyHash) => _context.Keys.Find(publicKeyHash) is { } row
        ? new(row.PublicKeyHash, row.DeviceId, row.FirstCertifiedAt)
        : null;

    /// <summary>Saves a profile, and tells whether something changed.</summary>
    public bool Save(CertificateProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var definition = JsonSerializer.Serialize(profile, Json);
        return Save(_context.Profiles.Find(profile.Name), new() { Name = profile.Name, Definition = definition });
    }

    /// <summary>Makes a label select a profile. <see langword="null"/> is the default label.</summary>
    /// <returns>Whether something changed.</returns>
    public bool SaveLabel(string? label, string profile) =>
        Save(_context.Labels.Find(label ?? ""), new() { Label = label ?? "", Profile = profile });

    /// <summary>Removes a label, and tells whether it existed. <see langword="null"/> is the default label.</summary>
    public bool RemoveLabel(string? label) => Remove(_context.Labels.Find(label ?? ""));

    /// <summary>Removes a profile from a device, and tells whether it had it.</summary>
    public bool RemoveDeviceProfile(Guid deviceId, string profile) =>
        Remove(_context.DeviceProfiles.Find(deviceId, profile));

    /// <summary>Saves what a device may request, and tells whether something changed.</summary>
    public bool Save(DeviceProfile allowed)
    {
        ArgumentNullException.ThrowIfNull(allowed);
        return Save(_context.DeviceProfiles.Find(allowed.DeviceId, allowed.Profile), new()
        {
            DeviceId = allowed.DeviceId,
            Profile = allowed.Profile,
            Subjects = allowed.Subjects,
            AlternativeNames = allowed.AlternativeNames,
            RenewalAllowed = allowed.RenewalAllowed,
        });
    }

    /// <inheritdoc/>
    public void Save(Device device)
    {
        ArgumentNullException.ThrowIfNull(device);
        Save(_context.Devices.Find(device.Id), new()
        {
            Id = device.Id,
            Name = device.Name,
            NormalizedName = device.Name.ToUpperInvariant(),
            State = device.State,
            EnrollmentRequired = device.EnrollmentRequired,
            StateReason = device.StateReason,
        });
    }

    /// <inheritdoc/>
    public void Save(EnrollmentCode code)
    {
        ArgumentNullException.ThrowIfNull(code);
        Save(_context.Codes.Find(code.Id), new()
        {
            Id = code.Id,
            DeviceId = code.DeviceId,
            Profile = code.Profile,
            Hash = code.Hash,
            ExpiresAt = code.ExpiresAt,
            State = code.State,
            PublicKeyHash = code.PublicKeyHash,
        });
    }

    /// <inheritdoc/>
    public void Save(EnrollmentRecord enrollment)
    {
        ArgumentNullException.ThrowIfNull(enrollment);
        Save(_context.Enrollments.Find(enrollment.Id), new()
        {
            Id = enrollment.Id,
            DeviceId = enrollment.DeviceId,
            Profile = enrollment.Profile,
            Operation = enrollment.Operation,
            PublicKeyHash = enrollment.PublicKeyHash,
            Request = enrollment.Request,
            StartedAt = enrollment.StartedAt,
            State = enrollment.State,
            CodeId = enrollment.CodeId,
            AuthorityRequest = enrollment.AuthorityRequest?.Value,
            CertificateThumbprint = enrollment.CertificateThumbprint,
            CompletedAt = enrollment.CompletedAt,
            Detail = enrollment.Detail,
        });
    }

    /// <inheritdoc/>
    public void Save(CertificateRecord certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
        Save(_context.Certificates.Find(certificate.Thumbprint), new()
        {
            Thumbprint = certificate.Thumbprint,
            Der = certificate.Der,
            IssuerHash = System.Convert.ToHexString(SHA256.HashData(parsed.IssuerName.RawData)),
            SerialNumber = parsed.SerialNumber,
            DeviceId = certificate.DeviceId,
            Profile = certificate.Profile,
            PublicKeyHash = certificate.PublicKeyHash,
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
            State = certificate.State,
            RevokedAt = certificate.RevokedAt,
            PublishedAt = certificate.PublishedAt,
            RevocationAttempts = certificate.RevocationAttempts,
            RevocationAttemptedAt = certificate.RevocationAttemptedAt,
            RevocationError = certificate.RevocationError,
        });
    }

    /// <inheritdoc/>
    public void Save(DeviceKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        Save(_context.Keys.Find(key.PublicKeyHash), new()
        {
            PublicKeyHash = key.PublicKeyHash,
            DeviceId = key.DeviceId,
            FirstCertifiedAt = key.FirstCertifiedAt,
        });
    }

    /// <inheritdoc/>
    public void Add(EnrollmentAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        _context.Alerts.Add(new()
        {
            Kind = alert.Kind,
            EnrollmentId = alert.EnrollmentId,
            At = alert.At,
            Detail = alert.Detail,
        });
        SaveChanges();
    }

    /// <summary>Lists the alerts, oldest first.</summary>
    public IReadOnlyList<EnrollmentAlert> ListAlerts() =>
        [.. _context.Alerts.OrderBy(a => a.Id).AsEnumerable()
            .Select(a => new EnrollmentAlert(a.Kind, a.EnrollmentId, a.At, a.Detail))];

    /// <inheritdoc/>
    public void Record(AuditEntry entry)
    {
        // Transactions run one at a time, even between programs, so no other event can take this number.
        var last = _context.AuditEvents.AsNoTracking().OrderByDescending(a => a.Sequence).FirstOrDefault();
        var recorded = AuditChain.Append(last is null ? null : Convert(last), entry);
        _context.AuditEvents.Add(new()
        {
            Sequence = recorded.Sequence,
            At = entry.At,
            AuthorKind = entry.Author.Kind,
            AuthorName = entry.Author.Name,
            Action = entry.Action,
            Result = entry.Result,
            Source = entry.Source,
            Device = entry.Device,
            Profile = entry.Profile,
            SerialNumber = entry.SerialNumber,
            OperationId = entry.OperationId,
            Detail = entry.Detail,
            PreviousHash = recorded.PreviousHash,
            Hash = recorded.Hash,
        });
        SaveChanges();
    }

    /// <summary>Lists the enrollments whose result is awaited.</summary>
    public IReadOnlyList<EnrollmentRecord> ListEnrollmentsInProgress() =>
        [.. _context.Enrollments
            .Where(e => e.State == EnrollmentState.Submitting || e.State == EnrollmentState.Pending
                || e.State == EnrollmentState.Unknown)
            .AsEnumerable().Select(Convert)];

    /// <summary>Lists the serial numbers of every certificate of the inventory.</summary>
    public IReadOnlyList<string> ListSerialNumbers() => [.. _context.Certificates.Select(c => c.SerialNumber)];

    /// <summary>Lists the names that the authority gives to the profiles.</summary>
    public IReadOnlyList<string> ListAuthorityProfiles() =>
        [.. _context.Profiles.Select(p => p.Definition).AsEnumerable()
            .Select(d => JsonSerializer.Deserialize<CertificateProfile>(d, Json)!.AuthorityProfile)];

    /// <summary>Saves a certificate that should have been known.</summary>
    public void Save(UnknownCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        Save(_context.UnknownCertificates.Find(certificate.SerialNumber), new()
        {
            SerialNumber = certificate.SerialNumber,
            Kind = certificate.Kind,
            Request = certificate.Request,
            Requester = certificate.Requester,
            CommonName = certificate.CommonName,
            NotAfter = certificate.NotAfter,
            FoundAt = certificate.FoundAt,
            Revoked = certificate.Revoked,
        });
    }

    /// <summary>Takes a certificate off the list of those that should have been known.</summary>
    public void Remove(UnknownCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        Remove(_context.UnknownCertificates.Find(certificate.SerialNumber));
    }

    /// <summary>
    /// Lists the certificates that should have been known, and that are neither expired nor revoked. The oldest come
    /// first.
    /// </summary>
    public IReadOnlyList<UnknownCertificate> ListUnknownCertificates(DateTimeOffset now) =>
        [.. _context.UnknownCertificates.Where(c => c.NotAfter > now && !c.Revoked)
            .OrderBy(c => c.FoundAt).ThenBy(c => c.SerialNumber).AsEnumerable()
            .Select(c => new UnknownCertificate(
                c.SerialNumber, c.Kind, c.Request, c.Requester, c.NotAfter, c.FoundAt)
            {
                CommonName = c.CommonName,
                Revoked = c.Revoked,
            })];

    /// <summary>Lists the events of the audit log, oldest first.</summary>
    /// <param name="device">Name of a device, to list only its events.</param>
    /// <param name="last">Number of events to list, from the end.</param>
    /// <param name="before">Number of an event, to list only those that come before.</param>
    public IReadOnlyList<AuditEvent> ListAuditEvents(string? device = null, int? last = null, long? before = null)
    {
        var rows = _context.AuditEvents.AsNoTracking();
        if (device is not null)
        {
            rows = rows.Where(a => a.Device == device);
        }

        if (before is { } next)
        {
            rows = rows.Where(a => a.Sequence < next);
        }

        rows = rows.OrderByDescending(a => a.Sequence);
        if (last is { } count)
        {
            rows = rows.Take(count);
        }

        var events = rows.AsEnumerable().Select(Convert).ToList();
        events.Reverse();
        return events;
    }

    /// <summary>Lists devices by name.</summary>
    /// <param name="after">Name after which to start.</param>
    /// <param name="count">Largest number of devices.</param>
    /// <param name="search">Part of the name.</param>
    /// <param name="state">State.</param>
    /// <returns>The devices, and how many there are without the limits.</returns>
    public (IReadOnlyList<DeviceSummary> Devices, int Total) ListDevices(
        string? after, int count, string? search = null, DeviceState? state = null)
    {
        var rows = _context.Devices.AsNoTracking();
        if (search?.ToUpperInvariant() is { } text)
        {
            rows = rows.Where(d => d.NormalizedName.Contains(text));
        }

        if (state is { } expected)
        {
            rows = rows.Where(d => d.State == expected);
        }

        // Counted before the page is cut, so that the reader knows how many devices match.
        var total = rows.Count();
        if (after?.ToUpperInvariant() is { } start)
        {
            rows = rows.Where(d => d.NormalizedName.CompareTo(start) > 0);
        }

        var devices = rows.OrderBy(d => d.NormalizedName).Take(count).AsEnumerable().Select(d => Convert(d)!).ToList();
        var ids = devices.Select(d => d.Id).ToList();

        // One question for the whole page, and not one for each device.
        var profiles = _context.DeviceProfiles.Where(p => ids.Contains(p.DeviceId))
            .Select(p => new { p.DeviceId, p.Profile }).AsEnumerable().ToLookup(p => p.DeviceId, p => p.Profile);
        var ends = _context.Certificates.Where(c => ids.Contains(c.DeviceId) && c.State == CertificateState.Active)
            .Select(c => new { c.DeviceId, c.NotAfter }).AsEnumerable().ToLookup(c => c.DeviceId, c => c.NotAfter);
        return
        (
            [.. devices.Select(d => new DeviceSummary(
                d, [.. profiles[d.Id].Order(StringComparer.Ordinal)], ends[d.Id].Any() ? ends[d.Id].Min() : null))],
            total
        );
    }

    /// <summary>Lists what a device may request.</summary>
    public IReadOnlyList<DeviceProfile> ListDeviceProfiles(Guid deviceId) =>
        [.. _context.DeviceProfiles.Where(p => p.DeviceId == deviceId).Select(p => p.Profile).OrderBy(p => p)
            .AsEnumerable().Select(p => FindDeviceProfile(deviceId, p)!)];

    /// <summary>Lists what the devices may request with a profile, by name of the device.</summary>
    public IReadOnlyList<(string Device, DeviceProfile Allowed)> ListAuthorizations(string profile) =>
        [.. _context.DeviceProfiles.AsNoTracking().Where(p => p.Profile == profile)
            .Join(_context.Devices, p => p.DeviceId, d => d.Id, (p, d) => new { d.Name, Allowed = p })
            .OrderBy(p => p.Name).AsEnumerable().Select(p => (p.Name, Convert(p.Allowed)))];

    /// <summary>Lists the events that follow a number, oldest first.</summary>
    public IReadOnlyList<AuditEvent> ListAuditEventsAfter(long sequence, int count) =>
        [.. _context.AuditEvents.AsNoTracking().Where(a => a.Sequence > sequence).OrderBy(a => a.Sequence).Take(count)
            .AsEnumerable().Select(Convert)];

    /// <summary>Tells whether the last event sent to a syslog server is still in the audit log, unchanged.</summary>
    public bool IsInAuditLog(SentPosition position)
    {
        ArgumentNullException.ThrowIfNull(position);
        return _context.AuditEvents.AsNoTracking()
            .Any(a => a.Sequence == position.Sequence && a.Hash == position.Hash);
    }

    /// <summary>
    /// Finds the first event of the audit log, if a removal of all those that came before it is recorded.
    /// </summary>
    public AuditEvent? FindStartAfterRemoval()
    {
        return ListAuditEventsAfter(0, 1) is [var first] && _context.AuditEvents.AsNoTracking()
            .Where(a => a.Action == AuditAction.AuditLogShortened).AsEnumerable()
            .Any(a => AuditChain.IsRemovalBefore(Convert(a).Entry, first))
            ? first
            : null;
    }

    /// <summary>
    /// Removes the oldest events of the audit log, up to the first one that must be kept, and records it.
    /// </summary>
    /// <param name="limit">Date from which an event is kept.</param>
    /// <param name="before">Number from which every event is kept, whatever its date.</param>
    /// <param name="now">Date of the removal.</param>
    /// <returns>Number of the last event removed, or <see langword="null"/> if there was none.</returns>
    public long? RemoveAuditEvents(DateTimeOffset limit, long before, DateTimeOffset now)
    {
        // The dates can go back if the clock was corrected, but the numbers cannot. The log must have no gap.
        var events = _context.AuditEvents.AsNoTracking();
        var kept = events.Where(a => a.At >= limit).OrderBy(a => a.Sequence).FirstOrDefault()?.Sequence ?? before;
        var last = events.Where(a => a.Sequence < Math.Min(kept, before)).OrderByDescending(a => a.Sequence)
            .FirstOrDefault();
        if (last is null)
        {
            return null;
        }

        // In this order: the database only accepts a removal that has just been recorded.
        Record(AuditChain.Shorten(Convert(last), now));
        events.Where(a => a.Sequence <= last.Sequence).ExecuteDelete();
        return last.Sequence;
    }

    /// <summary>Lists the last event sent to each syslog server.</summary>
    public IReadOnlyList<SentPosition> ListSentPositions() =>
        [.. _context.SentPositions.AsNoTracking().OrderBy(p => p.Server).AsEnumerable()
            .Select(p => new SentPosition(p.Server, p.Sequence, p.Hash, p.At))];

    /// <inheritdoc/>
    public IssuanceStop? FindIssuanceStop() => _context.IssuanceStops.Find(IssuanceStopRow.OnlyId) is { } row
        ? new(row.Reason, row.Author, row.At) { Restore = row.Restore }
        : null;

    /// <inheritdoc/>
    public void SaveIssuanceStop(IssuanceStop? value)
    {
        // There is one row at most: the previous one is removed before another is added.
        if (_context.IssuanceStops.Find(IssuanceStopRow.OnlyId) is { } previous)
        {
            _context.IssuanceStops.Remove(previous);
            _context.SaveChanges();
        }

        if (value is not null)
        {
            _context.IssuanceStops.Add(new()
            {
                Reason = value.Reason,
                Author = value.Author,
                At = value.At,
                Restore = value.Restore,
            });
            _context.SaveChanges();
        }
    }

    /// <summary>
    /// Stops the issuance because this database was restored: the last bans and the last certificates are not in it.
    /// </summary>
    /// <returns>The stop in force. The reason of an earlier stop is kept.</returns>
    public IssuanceStop DeclareRestored(AuditAuthor author, DateTimeOffset now)
    {
        var stop = FindIssuanceStop() ?? new("The database was restored from a backup.", author.Name, now);

        // The date tells a second restore from the first one, whose records may be being read.
        stop = stop with
        {
            At = stop.Restore == RestoreState.None ? stop.At : now,
            Restore = RestoreState.RecordsNotRead,
        };
        SaveIssuanceStop(stop);
        Record(new(now, author, AuditAction.DatabaseRestored, AuditResult.Success));
        return stop;
    }

    /// <summary>Gives a setting changed from the web interface, or nothing if it never was.</summary>
    public string? FindSetting(string name) => _context.Settings.Find(name)?.Value;

    /// <summary>Saves a setting, in place of its previous value.</summary>
    public void SaveSetting(string name, string value) =>
        Save(_context.Settings.Find(name), new() { Name = name, Value = value });

    /// <summary>Saves the last event sent to a syslog server.</summary>
    public void Save(SentPosition position)
    {
        ArgumentNullException.ThrowIfNull(position);
        Save(_context.SentPositions.Find(position.Server), new()
        {
            Server = position.Server,
            Sequence = position.Sequence,
            Hash = position.Hash,
            At = position.At,
        });
    }

    // Conversions from the rows to the types of the business modules.
    private static AuditEvent Convert(AuditRow row) => new(
        row.Sequence,
        new(row.At, new(row.AuthorKind, row.AuthorName), row.Action, row.Result)
        {
            Source = row.Source,
            Device = row.Device,
            Profile = row.Profile,
            SerialNumber = row.SerialNumber,
            OperationId = row.OperationId,
            Detail = row.Detail,
        },
        row.PreviousHash,
        row.Hash);

    private static Device? Convert(DeviceRow? row) => row is null
        ? null
        : new(row.Id, row.Name)
        {
            State = row.State,
            EnrollmentRequired = row.EnrollmentRequired,
            StateReason = row.StateReason,
        };

    private static DeviceProfile Convert(DeviceProfileRow row) => new(row.DeviceId, row.Profile)
    {
        Subjects = row.Subjects,
        AlternativeNames = row.AlternativeNames,
        RenewalAllowed = row.RenewalAllowed,
    };

    private static EnrollmentCode Convert(CodeRow row) =>
        new(row.Id, row.DeviceId, row.Profile, row.Hash, row.ExpiresAt)
        {
            State = row.State,
            PublicKeyHash = row.PublicKeyHash,
        };

    private static EnrollmentRecord Convert(EnrollmentRow row) =>
        new(row.Id, row.DeviceId, row.Profile, row.Operation, row.PublicKeyHash, row.Request, row.StartedAt)
        {
            State = row.State,
            CodeId = row.CodeId,
            AuthorityRequest = row.AuthorityRequest is null ? null : new(row.AuthorityRequest),
            CertificateThumbprint = row.CertificateThumbprint,
            CompletedAt = row.CompletedAt,
            Detail = row.Detail,
        };

    private static CertificateRecord Convert(CertificateRow row) => new(
        row.Thumbprint, row.Der, row.DeviceId, row.Profile, row.PublicKeyHash, row.NotBefore, row.NotAfter, row.State)
    {
        RevokedAt = row.RevokedAt,
        PublishedAt = row.PublishedAt,
        RevocationAttempts = row.RevocationAttempts,
        RevocationAttemptedAt = row.RevocationAttemptedAt,
        RevocationError = row.RevocationError,
    };

    /// <summary>Writes to the database at once, so that the reads that follow see the change.</summary>
    private bool SaveChanges()
    {
        var changed = _context.SaveChanges() > 0;

        // EF Core compares every row that it still knows at each change, so a long import would become very slow.
        _context.ChangeTracker.Clear();
        return changed;
    }

    /// <summary>Removes a row if it exists, and tells whether it did.</summary>
    private bool Remove<T>(T? existing)
        where T : class
    {
        if (existing is null)
        {
            return false;
        }

        _context.Remove(existing);
        return SaveChanges();
    }

    /// <summary>Adds a row, or changes the existing one, and tells whether something changed.</summary>
    private bool Save<T>(T? existing, T row)
        where T : class
    {
        if (existing is null)
        {
            _context.Add(row);
        }
        else
        {
            _context.Entry(existing).CurrentValues.SetValues(row);
        }

        return SaveChanges();
    }
}

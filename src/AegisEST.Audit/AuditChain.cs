//===============================================================================================================
// Name        : AuditChain.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Links the events of the audit log by their hashes.
// Description : Each hash covers the event and the hash of the previous one: a changed, removed or inserted
//               event is found by computing them again. The format is documented in docs/security.
//===============================================================================================================

using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace AegisEST.Audit;

/// <summary>A recorded event.</summary>
/// <param name="Sequence">Number, from 1, without gaps.</param>
/// <param name="Entry">Content.</param>
/// <param name="PreviousHash">Hash of the previous event.</param>
/// <param name="Hash">Hash of this event, which covers <paramref name="PreviousHash"/>.</param>
public sealed record AuditEvent(long Sequence, AuditEntry Entry, string PreviousHash, string Hash);

/// <summary>Result of a check.</summary>
/// <param name="Last">Number of the last event found intact, or 0.</param>
/// <param name="LastHash">Hash of this event.</param>
/// <param name="IsIntact">Whether every event was intact.</param>
public sealed record AuditCheck(long Last, string LastHash, bool IsIntact)
{
    /// <summary>Number of the first event. It is more than 1 if older events were removed.</summary>
    public long First { get; init; } = 1;
}

/// <summary>Links each event to the previous one, so that a later change is visible.</summary>
public static class AuditChain
{
    /// <summary>Stands for the hash before the first event.</summary>
    public static string Start { get; } = new('0', 64);

    /// <summary>Gives its number and its hash to an event.</summary>
    /// <param name="last">Last event recorded, or <see langword="null"/>.</param>
    /// <param name="entry">Content.</param>
    public static AuditEvent Append(AuditEvent? last, AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        return Append(last?.Sequence ?? 0, last?.Hash ?? Start, entry);
    }

    /// <summary>
    /// Describes the removal of the oldest events. Once recorded in the log, it proves where the log now begins.
    /// </summary>
    /// <param name="lastRemoved">Last of the removed events.</param>
    /// <param name="at">Date of the removal.</param>
    public static AuditEntry Shorten(AuditEvent lastRemoved, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(lastRemoved);
        return new(at, new(AuditAuthorKind.Service), AuditAction.AuditLogShortened, AuditResult.Success)
        {
            Detail = Describe(lastRemoved.Sequence, lastRemoved.Hash),
        };
    }

    /// <summary>Tells whether an event records the removal of everything that came before another one.</summary>
    /// <param name="entry">Event that may record it.</param>
    /// <param name="first">First event that remains.</param>
    public static bool IsRemovalBefore(AuditEntry entry, AuditEvent first)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(first);
        return entry.Action == AuditAction.AuditLogShortened && entry.Author.Kind == AuditAuthorKind.Service
            && entry.Detail == Describe(first.Sequence - 1, first.PreviousHash);
    }

    /// <summary>
    /// Checks a whole log, or what remains of it after a recorded removal. The end of a log that was cut can only be
    /// seen by comparing with a copy.
    /// </summary>
    public static AuditCheck Check(IEnumerable<AuditEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        IReadOnlyList<AuditEvent> log = [.. events];

        // A log that does not begin with event 1 must say so itself. The hash of the last event removed is then the
        // link to the first one that remains.
        var (last, hash, start) = (0L, Start, 1L);
        if (log is [{ Sequence: > 1 } first, ..] && log.Any(e => IsRemovalBefore(e.Entry, first)))
        {
            (last, hash, start) = (first.Sequence - 1, first.PreviousHash, first.Sequence);
        }

        // Each event is computed again from the previous one that was correct. The first difference ends the check,
        // since every hash after it depends on it.
        foreach (var found in log)
        {
            if (found != Append(last, hash, found.Entry))
            {
                return new(last, hash, false) { First = start };
            }

            (last, hash) = (found.Sequence, found.Hash);
        }

        return new(last, hash, true) { First = start };
    }

    /// <summary>Writes a date in the format that the hash covers.</summary>
    internal static string Format(DateTimeOffset date) => date.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    /// <summary>Links an event to the number and the hash of the previous one.</summary>
    private static AuditEvent Append(long last, string previous, AuditEntry entry)
    {
        // The number and the previous hash are covered too: an event cannot be moved, removed or inserted.
        var sequence = last + 1;
        return new(sequence, entry, previous, Hash(sequence, previous, entry));
    }

    /// <summary>
    /// Writes a removal. The database reads the number in this text before it accepts one: see the migration
    /// ShortenAuditLog.
    /// </summary>
    private static string Describe(long sequence, string hash) =>
        string.Create(CultureInfo.InvariantCulture, $"Events up to {sequence} removed. Last hash: {hash}");

    /// <summary>
    /// Each value is written with its length in bytes, so that two different events never give the same text. The
    /// format is documented in docs/security: changing it would make the existing logs look altered.
    /// </summary>
    private static string Hash(long sequence, string previous, AuditEntry entry)
    {
        var text = new StringBuilder();
        foreach (var value in new[]
        {
            "aegisest-audit-1",
            sequence.ToString(CultureInfo.InvariantCulture),
            previous,
            Format(entry.At),
            entry.Author.Kind.ToString(),
            entry.Author.Name,
            entry.Action.ToString(),
            entry.Result.ToString(),
            entry.Source,
            entry.Device,
            entry.Profile,
            entry.SerialNumber,
            entry.OperationId?.ToString(),
            entry.Detail,
        })
        {
            // An absent value is not the same as an empty one, which is written "0:,".
            text.Append(value is null
                ? "-,"
                : string.Create(CultureInfo.InvariantCulture, $"{Encoding.UTF8.GetByteCount(value)}:{value},"));
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())));
    }
}

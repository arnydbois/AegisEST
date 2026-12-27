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
/// <param name="Count">Number of events that were found intact, from the first one.</param>
/// <param name="LastHash">Hash of the last of them.</param>
/// <param name="IsIntact">Whether every event was intact.</param>
public sealed record AuditCheck(long Count, string LastHash, bool IsIntact);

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

        // The number and the previous hash are covered too: an event cannot be moved, removed or inserted.
        var sequence = (last?.Sequence ?? 0) + 1;
        var previous = last?.Hash ?? Start;
        return new(sequence, entry, previous, Hash(sequence, previous, entry));
    }

    /// <summary>Checks a whole log. The end of a log that was cut can only be seen by comparing with a copy.</summary>
    public static AuditCheck Check(IEnumerable<AuditEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        AuditEvent? last = null;

        // Each event is computed again from the previous one that was correct. The first difference ends the check,
        // since every hash after it depends on it.
        foreach (var found in events)
        {
            if (found != Append(last, found.Entry))
            {
                return Result(last, false);
            }

            last = found;
        }

        return Result(last, true);
    }

    /// <summary>Writes a date in the format that the hash covers.</summary>
    internal static string Format(DateTimeOffset date) => date.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    /// <summary>Describes the part of the log that was found intact.</summary>
    private static AuditCheck Result(AuditEvent? last, bool intact) =>
        new(last?.Sequence ?? 0, last?.Hash ?? Start, intact);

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

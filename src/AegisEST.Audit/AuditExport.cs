using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisEST.Audit;

/// <summary>Writes events for other programs, as one JSON object on each line.</summary>
public static class AuditExport
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>Writes the events. Nothing is left out, so that the reader can check the hashes.</summary>
    public static async Task WriteAsync(IEnumerable<AuditEvent> events, Stream target)
    {
        ArgumentNullException.ThrowIfNull(events);
        ArgumentNullException.ThrowIfNull(target);
        foreach (var audit in events)
        {
            await target.WriteAsync(Serialize(audit)).ConfigureAwait(false);
            target.WriteByte((byte)'\n');
        }
    }

    /// <summary>Writes one event, in ASCII and without a line break.</summary>
    internal static byte[] Serialize(AuditEvent audit)
    {
        var (sequence, entry, previousHash, hash) = audit;
        return JsonSerializer.SerializeToUtf8Bytes(
            new
            {
                sequence,
                at = AuditChain.Format(entry.At),
                authorKind = entry.Author.Kind,
                authorName = entry.Author.Name,
                entry.Action,
                entry.Result,
                entry.Source,
                entry.Device,
                entry.Profile,
                entry.SerialNumber,
                entry.OperationId,
                entry.Detail,
                previousHash,
                hash,
            },
            Json);
    }
}

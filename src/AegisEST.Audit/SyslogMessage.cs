using System.Globalization;
using System.Text;

namespace AegisEST.Audit;

/// <summary>Writes events in the syslog format (RFC 5424), framed for TLS (RFC 5425).</summary>
public static class SyslogMessage
{
    // "Log audit", in RFC 5424.
    private const int Facility = 13;

    /// <summary>Writes an event, preceded by its length.</summary>
    /// <param name="audit">Event.</param>
    /// <param name="host">Name of this computer.</param>
    public static byte[] Frame(AuditEvent audit, string host)
    {
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(host);
        var name = host.Length is > 0 and <= 255 && host.All(c => c is > ' ' and <= '~') ? host : "-";

        // The JSON text is pure ASCII, with the control characters escaped. So it needs no byte order mark, and a text
        // from elsewhere cannot imitate another message.
        var message = (byte[])
        [
            .. Encoding.ASCII.GetBytes(string.Create(
                CultureInfo.InvariantCulture,
                $"<{(Facility * 8) + Severity(audit.Entry)}>1 {audit.Entry.At.UtcDateTime:yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'} {name} AegisEST - {audit.Entry.Action} - ")),
            .. AuditExport.Serialize(audit),
        ];
        return [.. Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{message.Length} ")), .. message];
    }

    private static int Severity(AuditEntry entry) => entry switch
    {
        // Alert: someone must act at once.
        { Action: AuditAction.UnknownCertificateFound } => 1,
        { Result: AuditResult.Failed } => 3,
        { Result: AuditResult.Refused } => 4,
        _ => 6,
    };
}

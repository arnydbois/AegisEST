//===============================================================================================================
// Name        : SyslogMessage.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Writes an event as a syslog message.
// Description : Format of RFC 5424, with the length in front as TLS requires (RFC 5425). The content is the same
//               JSON as the export.
//===============================================================================================================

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

        // The host field only accepts visible ASCII. A dash means "unknown" in the standard.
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

        // On a TLS connection, nothing separates the messages: each one starts with its length (RFC 5425, section 4.3).
        return [.. Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{message.Length} ")), .. message];
    }

    /// <summary>Importance of an event, from 0 (emergency) to 7 (debug).</summary>
    private static int Severity(AuditEntry entry) => entry switch
    {
        // Alert: someone must act at once.
        { Action: AuditAction.UnknownCertificateFound } => 1,
        { Result: AuditResult.Failed } => 3,
        { Result: AuditResult.Refused } => 4,
        _ => 6,
    };
}

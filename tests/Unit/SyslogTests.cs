//===============================================================================================================
// Name        : SyslogTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the syslog messages.
// Description : Format, priority and names.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.SyslogTests
//===============================================================================================================

using System.Text;
using System.Text.Json;
using AegisEST.Audit;

namespace AegisEST.Tests.Unit;

/// <summary>Format of the syslog messages (RFC 5424).</summary>
public sealed class SyslogTests
{
    private static readonly AuditEntry Example = new(
        new DateTimeOffset(2026, 3, 1, 13, 0, 0, TimeSpan.FromHours(1)).AddTicks(1234567), World.Operator,
        AuditAction.DeviceBanned, AuditResult.Success)
    {
        Device = "sw-lab-01",
        Detail = "volé\r\n<13>1 - - - - - - false",
    };

    [Fact]
    public void Message_has_the_format_of_the_standard()
    {
        var recorded = AuditChain.Append(null, Example);
        var frame = Encoding.UTF8.GetString(SyslogMessage.Frame(recorded, "est.example.com"));

        // RFC 5425: length in bytes, then a space. RFC 5424: at most six digits after the second.
        var (length, message) = (frame[..frame.IndexOf(' ', StringComparison.Ordinal)], frame[(frame.IndexOf(' ', StringComparison.Ordinal) + 1)..]);
        Assert.Equal(Encoding.UTF8.GetByteCount(message), int.Parse(length, System.Globalization.CultureInfo.InvariantCulture));
        const string Header = "<110>1 2026-03-01T12:00:00.123456Z est.example.com AegisEST - DeviceBanned - ";
        Assert.StartsWith(Header + "{", message, StringComparison.Ordinal);

        // A text from elsewhere cannot start another message. Without this, a byte order mark would be required.
        Assert.All(message, c => Assert.InRange(c, ' ', '~'));

        // The content is the same as in an export, so that the collector can check the hashes.
        var content = JsonDocument.Parse(message[Header.Length..]).RootElement;
        Assert.Equal(recorded.Hash, content.GetProperty("hash").GetString());
        Assert.Equal("2026-03-01T12:00:00.1234567Z", content.GetProperty("at").GetString());
        Assert.Equal(Example.Detail, content.GetProperty("detail").GetString());
    }

    [Theory]
    [InlineData(AuditAction.DeviceBanned, AuditResult.Success, 110)]
    [InlineData(AuditAction.CertificateRequested, AuditResult.Refused, 108)]
    [InlineData(AuditAction.CertificateRevoked, AuditResult.Failed, 107)]
    [InlineData(AuditAction.UnknownCertificateFound, AuditResult.Success, 105)]
    public void Priority_shows_what_needs_attention(AuditAction action, AuditResult result, int priority)
    {
        // 13 is the "log audit" facility: 13 x 8 + severity.
        var frame = SyslogMessage.Frame(
            AuditChain.Append(null, Example with { Action = action, Result = result }), "est.example.com");
        Assert.Contains($" <{priority}>1 ", Encoding.ASCII.GetString(frame), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("serveur é")]
    public void Name_that_syslog_cannot_write_is_left_out(string host) => Assert.Contains(
        "Z - AegisEST ", Encoding.ASCII.GetString(SyslogMessage.Frame(AuditChain.Append(null, Example), host)),
        StringComparison.Ordinal);

    [Fact]
    public void Every_action_has_a_short_enough_name() =>
        Assert.All(Enum.GetNames<AuditAction>(), n => Assert.InRange(n.Length, 1, 32));
}

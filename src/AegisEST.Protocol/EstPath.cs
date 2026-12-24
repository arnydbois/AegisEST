using System.Diagnostics.CodeAnalysis;

namespace AegisEST.Protocol;

/// <summary>An EST request path: an operation and an optional label (RFC 7030 section 3.2.2).</summary>
/// <param name="Operation">Requested operation.</param>
/// <param name="Label">Label, or <see langword="null"/> for the default service.</param>
public sealed record EstPath(EstOperation Operation, string? Label)
{
    /// <summary>Path prefix registered for EST.</summary>
    public const string Prefix = "/.well-known/est/";

    private const int MaxLabelLength = 64;

    private static readonly Dictionary<string, EstOperation> Operations = new(StringComparer.Ordinal)
    {
        ["cacerts"] = EstOperation.CaCerts,
        ["csrattrs"] = EstOperation.CsrAttrs,
        ["simpleenroll"] = EstOperation.SimpleEnroll,
        ["simplereenroll"] = EstOperation.SimpleReenroll,
        ["fullcmc"] = EstOperation.FullCmc,
        ["serverkeygen"] = EstOperation.ServerKeyGen,
    };

    /// <summary>
    /// Tells whether a label can be configured. An operation name is refused, as the RFC requires.
    /// Only ASCII letters, digits, hyphens and underscores are accepted, which is an AegisEST choice.
    /// </summary>
    public static bool IsValidLabel([NotNullWhen(true)] string? label) =>
        label is { Length: > 0 and <= MaxLabelLength }
        && label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
        && !Operations.Keys.Contains(label, StringComparer.OrdinalIgnoreCase);

    /// <summary>Parses the path of a request, without its query string.</summary>
    public static bool TryParse(string? path, [NotNullWhen(true)] out EstPath? result)
    {
        result = null;
        if (path is null || !path.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var segments = path[Prefix.Length..].Split('/');
        var label = segments.Length == 2 ? segments[0] : null;
        if (segments.Length > 2
            || (segments.Length == 2 && !IsValidLabel(label))
            || !Operations.TryGetValue(segments[^1], out var operation))
        {
            return false;
        }

        result = new EstPath(operation, label);
        return true;
    }
}

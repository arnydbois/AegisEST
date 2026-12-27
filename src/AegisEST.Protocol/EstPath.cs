//===============================================================================================================
// Name        : EstPath.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the path of an EST request.
// Description : Separates the operation from the optional label, and tells whether a label can be configured.
//===============================================================================================================

using System.Diagnostics.CodeAnalysis;

namespace AegisEST.Protocol;

/// <summary>An EST request path: an operation and an optional label (RFC 7030 section 3.2.2).</summary>
/// <param name="Operation">Requested operation.</param>
/// <param name="Label">Label, or <see langword="null"/> for the default service.</param>
public sealed record EstPath(EstOperation Operation, string? Label)
{
    /// <summary>Path prefix registered for EST.</summary>
    public const string Prefix = "/.well-known/est/";

    /// <summary>Longest label, in characters. An AegisEST choice.</summary>
    private const int MaxLabelLength = 64;

    /// <summary>Names of the operations in the address. Their case matters, as in every path (RFC 3986).</summary>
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

        // Either "operation" or "label/operation". An empty label, as in "//cacerts", is refused.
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

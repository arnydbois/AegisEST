//===============================================================================================================
// Name        : ServerTexts.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Recognizes the English texts of the server, to translate them.
// Description : The server explains a mistake and describes an event in English, in the audit log and in the answers
//               for programs. Each text "Server_…" of Texts.resx is the model of one of them.
//===============================================================================================================

namespace AegisEST.Web;

/// <summary>Texts of the server that the interface can translate.</summary>
/// <param name="english">Texts of the interface in English, by key.</param>
public sealed class ServerTexts(IEnumerable<KeyValuePair<string, string>> english)
{
    /// <summary>Beginning of the keys of these texts.</summary>
    private const string Prefix = "Server_";

    // The most precise model is tried first.
    private readonly List<(string Key, string[] Parts)> _models = [.. english
        .Where(e => e.Key.StartsWith(Prefix, StringComparison.Ordinal))
        .Select(e => (e.Key, Parts: Split(e.Value)))
        .OrderByDescending(m => m.Parts.Sum(p => p.Length))];

    /// <summary>Translates a text, or the parts of it that are known. The rest stays as it is.</summary>
    /// <param name="text">Text of the server.</param>
    /// <param name="write">Writes a text of the interface, from its key and its values.</param>
    public string Translate(string text, Func<string, object[], string> write)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(write);

        // A description lists several elements. Each one is translated on its own.
        if (text.Split("; ") is { Length: > 1 } elements
            && elements.Select(e => Translate(e, write)).ToList() is var translations && !translations.SequenceEqual(elements))
        {
            return translations.Aggregate((all, e) => write("Join_elements", [all, e]));
        }

        foreach (var (key, parts) in _models)
        {
            if (Read(text, parts) is { } values)
            {
                return write(key, values);
            }
        }

        // What a sentence is about can come first, such as a device or an address.
        return text.Split(": ", 2) is [var about, var rest] && Translate(rest, write) is var translated && translated != rest
            ? write("Join_about", [Translate(about, write), translated])
            : text;
    }

    /// <summary>Finds the values in a text, or <see langword="null"/> if it does not follow the model.</summary>
    private static object[]? Read(string text, string[] parts)
    {
        if (parts is [var whole])
        {
            return text == whole ? [] : null;
        }

        if (!text.StartsWith(parts[0], StringComparison.Ordinal))
        {
            return null;
        }

        // Each value has at least one character, and ends where the next part of the model begins.
        var values = new object[parts.Length - 1];
        var start = parts[0].Length;
        for (var i = 0; i < values.Length; i++)
        {
            var next = parts[i + 1];
            var end = i == values.Length - 1
                ? text.EndsWith(next, StringComparison.Ordinal) ? text.Length - next.Length : -1
                : start < text.Length ? text.IndexOf(next, start + 1, StringComparison.Ordinal) : -1;
            if (end <= start)
            {
                return null;
            }

            values[i] = text[start..end];
            start = end + next.Length;
        }

        return values;
    }

    /// <summary>Cuts a model at its values, which are numbered in their order in English.</summary>
    private static string[] Split(string model)
    {
        var parts = new List<string>();
        for (var number = 0; model.Split($"{{{number}}}", 2) is [var before, var after]; number++)
        {
            parts.Add(before);
            model = after;
        }

        return [.. parts, model];
    }
}

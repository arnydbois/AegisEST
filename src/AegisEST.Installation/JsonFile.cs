//===============================================================================================================
// Name        : JsonFile.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads and writes the parts of a configuration file.
// Description : Keeps the settings that the assistants do not know. The comments of the file are lost, but the previous
//               file is kept.
//===============================================================================================================

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AegisEST.Installation;

/// <summary>Configuration file as a tree, without knowing all its settings.</summary>
internal static class JsonFile
{
    private static readonly JsonDocumentOptions Reading = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>The names of the accounts stay readable: these files are not part of a web page.</summary>
    private static readonly JsonSerializerOptions Writing = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>Reads a file. Without content, it is empty.</summary>
    /// <exception cref="InvalidDataException">The content is not valid.</exception>
    public static JsonObject Read(string? content, string name)
    {
        try
        {
            return content is null ? [] : JsonNode.Parse(content, documentOptions: Reading)!.AsObject();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or NullReferenceException)
        {
            throw new InvalidDataException(Texts.Get("Error.BadFile", name, e.Message), e);
        }
    }

    /// <summary>Gives the content of a file.</summary>
    public static string Write(JsonObject file) => file.ToJsonString(Writing);

    /// <summary>Whether a file already says the same. Its comments and its layout do not count.</summary>
    public static bool Says(string path, string content)
    {
        try
        {
            return File.Exists(path) && JsonNode.DeepEquals(Read(File.ReadAllText(path), path), Read(content, path));
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    /// <summary>Finds a part of a file, or adds it.</summary>
    public static JsonObject Part(JsonObject parent, string name)
    {
        if (parent[name] is JsonObject found)
        {
            return found;
        }

        var added = new JsonObject();
        parent[name] = added;
        return added;
    }

    /// <summary>Reads a text, or gives <see langword="null"/> if it is missing.</summary>
    /// <exception cref="InvalidOperationException">The value is not a text.</exception>
    public static string? Text(JsonNode? node) => node?.GetValue<string>();
}

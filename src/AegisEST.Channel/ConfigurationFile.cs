//===============================================================================================================
// Name        : ConfigurationFile.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the configuration files of the three programs.
// Description : JSON with comments allowed. An unknown, missing or empty setting stops the program with a
//               message that names it.
//===============================================================================================================

using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisEST.Channel;

/// <summary>Reads configuration files. A mistyped or missing setting is an error, never a silent default.</summary>
public static class ConfigurationFile
{
    /// <summary>
    /// Comments and trailing commas are accepted, since a person writes these files. Unknown names are not.
    /// </summary>
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        RespectNullableAnnotations = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>Finds the file given with <c>--config</c>, or a default one next to the program.</summary>
    /// <exception cref="InvalidDataException">The arguments are not valid.</exception>
    public static string FindPath(IReadOnlyList<string> arguments, string defaultName) => arguments switch
    {
        [] => Path.Combine(AppContext.BaseDirectory, defaultName),
        ["--config", var path] => path,
        _ => throw new InvalidDataException("Usage: [--config <file>]"),
    };

    /// <summary>Reads a file.</summary>
    /// <exception cref="InvalidDataException">The content is not valid. The message names the setting.</exception>
    public static T Read<T>(string path)
    {
        using var file = File.OpenRead(path);
        try
        {
            return JsonSerializer.Deserialize<T>(file, Json)
                ?? throw new InvalidDataException($"{path} is empty.");
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"{path} is not valid: {e.Message}", e);
        }
    }
}

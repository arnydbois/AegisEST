//===============================================================================================================
// Name        : ServerConfiguration.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Configuration files of the EST server.
// Description : Reads the current files, to show their values in the assistant, then writes the new ones. The settings
//               that the assistant does not know, such as the CRLs or the syslog server, are kept.
//===============================================================================================================

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AegisEST.Installation;

/// <summary>Content of <c>control.json</c> and <c>gateway.json</c>.</summary>
public sealed class ServerConfiguration
{
    private static readonly JsonDocumentOptions Reading = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>The names of the accounts stay readable: these files are not part of a web page.</summary>
    private static readonly JsonSerializerOptions Writing = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly JsonObject _control;
    private readonly JsonObject _gateway;

    private ServerConfiguration(JsonObject control, JsonObject gateway)
    {
        _control = control;
        _gateway = gateway;
        KeepsFiles = (HasFiles(gateway["certificate"]), HasFiles(control["administration"]?["certificate"]));
    }

    /// <summary>Whether each certificate is in files. The assistant keeps them unless another certificate is chosen.</summary>
    public (bool Gateway, bool Web) KeepsFiles { get; }

    /// <summary>Reads the files.</summary>
    /// <param name="control">Content of <c>control.json</c>, or <see langword="null"/> if there is none.</param>
    /// <param name="gateway">Content of <c>gateway.json</c>, or <see langword="null"/> if there is none.</param>
    /// <exception cref="InvalidDataException">A file is not valid.</exception>
    public static ServerConfiguration Parse(string? control, string? gateway)
    {
        return new(Read(control, "control.json"), Read(gateway, "gateway.json"));

        static JsonObject Read(string? content, string name)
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
    }

    /// <summary>Values to show in the assistant. What the files do not say keeps its usual value.</summary>
    /// <exception cref="InvalidDataException">A setting has not the right type.</exception>
    public ServerSettings Read()
    {
        try
        {
            var usual = new ServerSettings();
            var web = _control["administration"];
            return usual with
            {
                // Each program names the account of the other one.
                ControlAccount = Text(_gateway["channel"]?["peerAccount"]) ?? "",
                GatewayAccount = Text(_control["channel"]?["peerAccount"]) ?? "",
                Authority = Text(_gateway["authority"]?["adcs"]) ?? Text(_control["authority"]?["adcs"]) ?? "",
                GatewayListen = Text(_gateway["listen"]) ?? usual.GatewayListen,
                GatewayCertificate = Thumbprint(_gateway["certificate"]),
                WebListen = Text(web?["listen"]) ?? usual.WebListen,
                WebCertificate = Thumbprint(web?["certificate"]),
                Readers = Members(web, "reader"),
                Operators = Members(web, "operator"),
                Administrators = Members(web, "administrator"),
                Database = Text(_control["database"]) ?? usual.Database,
                ControlLogs = Text(_control["logs"]?["folder"]) ?? usual.ControlLogs,
                GatewayLogs = Text(_gateway["logs"]?["folder"]) ?? usual.GatewayLogs,
            };
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidDataException(e.Message, e);
        }
    }

    /// <summary>Gives the content of both files with new values.</summary>
    public (string Control, string Gateway) Write(ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var control = _control.DeepClone().AsObject();
        control["database"] = settings.Database;
        Part(control, "logs")["folder"] = settings.ControlLogs;
        Connect(control, settings.GatewayAccount);
        Part(control, "authority")["adcs"] = settings.Authority;
        var web = Part(control, "administration");
        web["listen"] = settings.WebListen;
        Choose(web, settings.WebCertificate);
        var roles = Part(web, "roles");
        Give(roles, "reader", settings.Readers);
        Give(roles, "operator", settings.Operators);
        Give(roles, "administrator", settings.Administrators);

        var gateway = _gateway.DeepClone().AsObject();
        gateway["listen"] = settings.GatewayListen;
        Choose(gateway, settings.GatewayCertificate);
        Part(gateway, "authority")["adcs"] = settings.Authority;
        Connect(gateway, settings.ControlAccount);
        Part(gateway, "logs")["folder"] = settings.GatewayLogs;
        return (control.ToJsonString(Writing), gateway.ToJsonString(Writing));

        void Connect(JsonObject file, string peer)
        {
            var channel = Part(file, "channel");
            channel["address"] = Text(_control["channel"]?["address"]) ?? "AegisEST";
            channel["peerAccount"] = peer;
        }

        static void Choose(JsonObject parent, string thumbprint)
        {
            // Without a choice, the files of the current configuration stay.
            if (thumbprint.Length > 0)
            {
                parent["certificate"] = new JsonObject { ["thumbprint"] = thumbprint };
            }
        }

        static void Give(JsonObject roles, string role, IReadOnlyList<string> members) =>
            roles[role] = new JsonArray([.. members.Select(m => JsonValue.Create(m))]);
    }

    /// <summary>Finds a part of a file, or adds it.</summary>
    private static JsonObject Part(JsonObject parent, string name)
    {
        if (parent[name] is JsonObject found)
        {
            return found;
        }

        var added = new JsonObject();
        parent[name] = added;
        return added;
    }

    private static string? Text(JsonNode? node) => node?.GetValue<string>();

    /// <summary>Reads a thumbprint, which can be written with spaces.</summary>
    private static string Thumbprint(JsonNode? certificate) =>
        string.Concat((Text(certificate?["thumbprint"]) ?? "").Where(char.IsAsciiHexDigit)).ToUpperInvariant();

    private static bool HasFiles(JsonNode? certificate) => (certificate as JsonObject)?.ContainsKey("certificateFile") == true;

    private static IReadOnlyList<string> Members(JsonNode? web, string role) =>
        [.. (web?["roles"]?[role]?.AsArray() ?? []).Select(m => Text(m) ?? "")];
}

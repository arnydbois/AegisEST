//===============================================================================================================
// Name        : ServerConfiguration.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Configuration files of the EST server.
// Description : Reads the current files, to show their values in the assistant, then writes the new ones. The settings
//               that the assistant does not know, such as the CRLs or the syslog server, are kept.
//===============================================================================================================

using System.Text.Json.Nodes;

namespace AegisEST.Installation;

/// <summary>Content of <c>control.json</c> and <c>gateway.json</c>.</summary>
public sealed class ServerConfiguration
{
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
    public static ServerConfiguration Parse(string? control, string? gateway) =>
        new(JsonFile.Read(control, "control.json"), JsonFile.Read(gateway, "gateway.json"));

    /// <summary>Values to show in the assistant. What the files do not say keeps its usual value.</summary>
    /// <param name="folder">Folder of the configuration files.</param>
    /// <exception cref="InvalidDataException">A setting has not the right type.</exception>
    public ServerSettings Read(string folder = ServerSettings.DefaultFolder)
    {
        try
        {
            var usual = ServerSettings.In(folder);
            var web = _control["administration"];
            return usual with
            {
                // Each program names the account of the other one.
                ControlAccount = JsonFile.Text(_gateway["channel"]?["peerAccount"]) ?? "",
                GatewayAccount = JsonFile.Text(_control["channel"]?["peerAccount"]) ?? "",
                Authority = JsonFile.Text(_gateway["authority"]?["adcs"]) ?? JsonFile.Text(_control["authority"]?["adcs"]) ?? "",
                GatewayListen = JsonFile.Text(_gateway["listen"]) ?? usual.GatewayListen,
                GatewayCertificate = Thumbprint(_gateway["certificate"]),
                WebListen = JsonFile.Text(web?["listen"]) ?? usual.WebListen,
                WebCertificate = Thumbprint(web?["certificate"]),
                Readers = Members(web, "reader"),
                Operators = Members(web, "operator"),
                Administrators = Members(web, "administrator"),
                Database = JsonFile.Text(_control["database"]) ?? usual.Database,
                ControlLogs = JsonFile.Text(_control["logs"]?["folder"]) ?? usual.ControlLogs,
                GatewayLogs = JsonFile.Text(_gateway["logs"]?["folder"]) ?? usual.GatewayLogs,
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
        JsonFile.Part(control, "logs")["folder"] = settings.ControlLogs;
        Connect(control, settings.GatewayAccount);
        JsonFile.Part(control, "authority")["adcs"] = settings.Authority;
        var web = JsonFile.Part(control, "administration");
        web["listen"] = settings.WebListen;
        Choose(web, settings.WebCertificate);
        var roles = JsonFile.Part(web, "roles");
        Give(roles, "reader", settings.Readers);
        Give(roles, "operator", settings.Operators);
        Give(roles, "administrator", settings.Administrators);

        var gateway = _gateway.DeepClone().AsObject();
        gateway["listen"] = settings.GatewayListen;
        Choose(gateway, settings.GatewayCertificate);
        JsonFile.Part(gateway, "authority")["adcs"] = settings.Authority;
        Connect(gateway, settings.ControlAccount);
        JsonFile.Part(gateway, "logs")["folder"] = settings.GatewayLogs;
        return (JsonFile.Write(control), JsonFile.Write(gateway));

        void Connect(JsonObject file, string peer)
        {
            var channel = JsonFile.Part(file, "channel");
            channel["address"] = JsonFile.Text(_control["channel"]?["address"]) ?? "AegisEST";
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

    /// <summary>Reads a thumbprint, which can be written with spaces.</summary>
    private static string Thumbprint(JsonNode? certificate) =>
        string.Concat((JsonFile.Text(certificate?["thumbprint"]) ?? "").Where(char.IsAsciiHexDigit)).ToUpperInvariant();

    private static bool HasFiles(JsonNode? certificate) => (certificate as JsonObject)?.ContainsKey("certificateFile") == true;

    private static IReadOnlyList<string> Members(JsonNode? web, string role) =>
        [.. (web?["roles"]?[role]?.AsArray() ?? []).Select(m => JsonFile.Text(m) ?? "")];
}

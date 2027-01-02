//===============================================================================================================
// Name        : SettingsFile.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Settings of an installation without a window, in a JSON file.
// Description : Each setting has the name of the property of the assistant. A setting that is not in the file keeps its
//               current value, or its usual one. An unknown name is refused, so that a mistake is never ignored. No
//               setting is a secret: the accounts have no password to give.
//===============================================================================================================

using System.Text.Json;
using System.Text.Json.Nodes;

namespace AegisEST.Installation;

/// <summary>Reads the file, and keeps what is wrong in it.</summary>
internal sealed class SettingsFile
{
    private static readonly JsonDocumentOptions Reading = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        AllowDuplicateProperties = false,
    };

    private readonly JsonObject _content = [];
    private readonly List<Problem> _problems = [];
    private readonly HashSet<string> _known = ["role"];

    /// <summary>Reads the content of a file.</summary>
    public SettingsFile(string content)
    {
        try
        {
            _content = JsonNode.Parse(content, documentOptions: Reading) as JsonObject ?? throw new JsonException("It is not an object.");
        }
        catch (JsonException e)
        {
            _problems.Add(new("", "UnreadableSettings", e.Message));
            return;
        }

        Role = Text(nameof(Role), "");
    }

    /// <summary>Reads a file of the disk.</summary>
    public static SettingsFile Open(string path)
    {
        try
        {
            return new(File.ReadAllText(path));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new(new Problem("", "UnreadableSettings", e.Message));
        }
    }

    private SettingsFile(Problem problem) => _problems.Add(problem);

    /// <summary>Role to install: <c>server</c>, <c>publisher</c> or <c>domain</c>.</summary>
    public string Role { get; } = "";

    /// <summary>What is wrong, once the settings of the role were read.</summary>
    public IReadOnlyList<Problem> Problems =>
        [.. _problems, .. _content.Select(s => s.Key).Where(name => !_known.Contains(name)).Select(name => new Problem(name, "UnknownSetting"))];

    /// <summary>Whether the file could be read at all.</summary>
    public bool IsReadable => _problems.TrueForAll(p => p.Text != "UnreadableSettings");

    /// <summary>Reads the settings of the EST server.</summary>
    /// <param name="current">Settings in use, or the usual ones.</param>
    /// <returns>The settings, and the DNS name of the web interface.</returns>
    public (ServerSettings Settings, string WebName) Server(ServerSettings current)
    {
        var name = Text("WebName", "");
        var shortcut = Read(nameof(current.DesktopShortcut), current.DesktopShortcut.Length > 0, "true", node => node.GetValue<bool>());
        var signIn = Read(nameof(current.WindowsSignIn), current.WindowsSignIn.Length > 0, "true", node => node.GetValue<bool>());
        var settings = ServerOnly(current);
        return (settings with
        {
            DesktopShortcut = shortcut ? WebShortcut.Address(name, settings.WebListen) : "",
            WindowsSignIn = signIn ? name : "",
        }, name);
    }

    /// <summary>Reads the settings that do not depend on each other.</summary>
    private ServerSettings ServerOnly(ServerSettings current) => new()
    {
        ControlAccount = Text(nameof(current.ControlAccount), current.ControlAccount),
        GatewayAccount = Text(nameof(current.GatewayAccount), current.GatewayAccount),
        Authority = Text(nameof(current.Authority), current.Authority),
        GatewayListen = Text(nameof(current.GatewayListen), current.GatewayListen),
        GatewayCertificate = Thumbprint(nameof(current.GatewayCertificate), current.GatewayCertificate),
        GatewayNetworks = string.Join(", ", List(nameof(current.GatewayNetworks), [current.GatewayNetworks])),
        WebListen = Text(nameof(current.WebListen), current.WebListen),
        WebCertificate = Thumbprint(nameof(current.WebCertificate), current.WebCertificate),
        WebNetworks = string.Join(", ", List(nameof(current.WebNetworks), [current.WebNetworks])),
        Readers = List(nameof(current.Readers), current.Readers),
        Operators = List(nameof(current.Operators), current.Operators),
        Administrators = List(nameof(current.Administrators), current.Administrators),
        Database = Text(nameof(current.Database), current.Database),
        ControlLogs = Text(nameof(current.ControlLogs), current.ControlLogs),
        GatewayLogs = Text(nameof(current.GatewayLogs), current.GatewayLogs),
    };

    /// <summary>Reads the settings of the publisher.</summary>
    public PublisherSettings Publisher(PublisherSettings current) => new()
    {
        PublisherAccount = Text(nameof(current.PublisherAccount), current.PublisherAccount),
        Authority = Text(nameof(current.Authority), current.Authority),
        PublisherLogs = Text(nameof(current.PublisherLogs), current.PublisherLogs),
    };

    /// <summary>Reads the settings of the preparation of the domain.</summary>
    public DomainSettings Domain(DomainSettings current) => new()
    {
        WebName = Text(nameof(current.WebName), current.WebName),
        WebAddress = Text(nameof(current.WebAddress), current.WebAddress),
        EstServer = Text(nameof(current.EstServer), current.EstServer),
        AuthorityServer = Text(nameof(current.AuthorityServer), current.AuthorityServer),
        ControlName = Text(nameof(current.ControlName), current.ControlName),
        GatewayName = Text(nameof(current.GatewayName), current.GatewayName),
        PublisherName = Text(nameof(current.PublisherName), current.PublisherName),
        ReaderGroup = Group(nameof(current.ReaderGroup), current.ReaderGroup),
        OperatorGroup = Group(nameof(current.OperatorGroup), current.OperatorGroup),
        AdministratorGroup = Group(nameof(current.AdministratorGroup), current.AdministratorGroup),
    };

    /// <summary>Name of a setting in the file and in the report.</summary>
    public static string NameOf(string property) => JsonNamingPolicy.CamelCase.ConvertName(property);

    private string Text(string setting, string current) => Read(setting, current, "\"text\"", node => node.GetValue<string>().Trim());

    /// <summary>Windows shows a thumbprint with spaces, and sometimes with a mark that cannot be seen.</summary>
    private string Thumbprint(string setting, string current) =>
        string.Concat(Text(setting, current).Where(c => !char.IsWhiteSpace(c) && c != '\u200e')).ToUpperInvariant();

    private IReadOnlyList<string> List(string setting, IReadOnlyList<string> current) =>
        Read(setting, current, "[\"text\"]", node => [.. node.AsArray().Select(n => n!.GetValue<string>().Trim())]);

    private AccessGroup Group(string setting, AccessGroup current) => Read(setting, current, "{\"name\": \"text\", \"exists\": false}", node =>
    {
        var group = node.AsObject();
        return group.All(p => p.Key is "name" or "exists")
            ? new(group["name"]!.GetValue<string>().Trim(), group["exists"]?.GetValue<bool>() ?? false)
            : throw new FormatException();
    });

    /// <summary>Reads a setting. Without it, the current value stays.</summary>
    /// <param name="setting">Name of the property.</param>
    /// <param name="current">Value without the setting.</param>
    /// <param name="form">Form of the value, to show.</param>
    /// <param name="read">Reads the value.</param>
    private T Read<T>(string setting, T current, string form, Func<JsonNode, T> read)
    {
        var name = NameOf(setting);
        _known.Add(name);
        if (!_content.TryGetPropertyValue(name, out var node))
        {
            return current;
        }

        try
        {
            return read(node!);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or NullReferenceException)
        {
            _problems.Add(new(setting, "BadType", form));
            return current;
        }
    }
}

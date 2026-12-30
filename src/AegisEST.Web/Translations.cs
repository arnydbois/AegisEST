//===============================================================================================================
// Name        : Translations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Gives the texts in the language of the user.
// Description : Reads Texts.resx (English) and Texts.fr.resx (French), and writes dates in the time zone of the
//               browser.
//===============================================================================================================

using System.Collections;
using System.Globalization;
using System.Resources;
using System.Text.Json;
using Microsoft.Extensions.Localization;

namespace AegisEST.Web;

/// <summary>Marks the resource files that contain the texts.</summary>
public sealed class Texts;

/// <summary>Texts in the language of the user. They are in <c>Texts.resx</c> and <c>Texts.fr.resx</c>.</summary>
public sealed class Translations(IStringLocalizer<Texts> texts)
{
    // The models are the texts in English, whatever the language of the person.
    private readonly ServerTexts _server = new(new ResourceManager(typeof(Texts))
        .GetResourceSet(CultureInfo.InvariantCulture, true, false)!.Cast<DictionaryEntry>()
        .Select(e => KeyValuePair.Create((string)e.Key, (string)e.Value!)));

    /// <summary>Gives a text.</summary>
    public string this[string key] => texts[key];

    /// <summary>Gives a text that contains values.</summary>
    public string this[string key, params object[] arguments] => texts[key, arguments];

    /// <summary>Translates a word of the API. A word added since is shown as it is.</summary>
    public string Word(string kind, string word) =>
        texts[$"{kind}_{word}"] is { ResourceNotFound: false } text ? text : word;

    /// <summary>Explains a failure.</summary>
    public string Failure(ApiException failure)
    {
        ArgumentNullException.ThrowIfNull(failure);

        // A code that this version does not know is explained by the text of the API, in English.
        return texts[$"Problem_{failure.Code}", Server(failure.Message)] is { ResourceNotFound: false } text ? text : failure.Message;
    }

    /// <summary>Translates a text that the server writes in English.</summary>
    public string Server(string text) => _server.Translate(text, (key, values) => texts[key, values]);

    /// <summary>Translates the detail of an event.</summary>
    public string Detail(AuditEvent item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return item switch
        {
            { Detail: null } => "",

            // A person wrote this reason.
            { Action: "deviceBanned" or "issuanceStopped" } => item.Detail,

            // One word, which the manual explains and which is the same in the copy sent to a syslog server.
            { Action: "certificateRequested" } when Word("Refusal", JsonNamingPolicy.CamelCase.ConvertName(item.Detail)) is var word
                => word.Length > 0 && !word.Equals(item.Detail, StringComparison.OrdinalIgnoreCase) ? $"{word} ({item.Detail})" : item.Detail,
            _ => Server(item.Detail),
        };
    }

    /// <summary>Writes a date and a time in the time zone of the browser.</summary>
    public static string Time(DateTimeOffset at) => at.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    /// <summary>Writes a date in the time zone of the browser.</summary>
    public static string Date(DateTimeOffset at) => at.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
}

//===============================================================================================================
// Name        : Translations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Gives the texts in the language of the user.
// Description : Reads Texts.resx (English) and Texts.fr.resx (French), and writes dates in the time zone of the
//               browser.
//===============================================================================================================

using System.Globalization;
using Microsoft.Extensions.Localization;

namespace AegisEST.Web;

/// <summary>Marks the resource files that contain the texts.</summary>
public sealed class Texts;

/// <summary>Texts in the language of the user. They are in <c>Texts.resx</c> and <c>Texts.fr.resx</c>.</summary>
public sealed class Translations(IStringLocalizer<Texts> texts)
{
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
        return texts[$"Problem_{failure.Code}", failure.Message] is { ResourceNotFound: false } text ? text : failure.Message;
    }

    /// <summary>Writes a date and a time in the time zone of the browser.</summary>
    public static string Time(DateTimeOffset at) => at.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    /// <summary>Writes a date in the time zone of the browser.</summary>
    public static string Date(DateTimeOffset at) => at.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
}

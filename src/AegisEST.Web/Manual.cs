//===============================================================================================================
// Name        : Manual.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Links from the interface to the manual.
// Description : Gives the topic that explains each page. A test checks that every page has one.
//===============================================================================================================

using System.Collections.Frozen;
using System.Globalization;

namespace AegisEST.Web;

/// <summary>Links to the manual, which is a file for each language in <c>wwwroot/manual</c>.</summary>
public static class Manual
{
    /// <summary>Name of the browser tab that shows the manual, always the same one.</summary>
    public const string Tab = "aegisest-manual";

    /// <summary>Topic that explains each page.</summary>
    public static readonly FrozenDictionary<string, string> Topics = new Dictionary<string, string>
    {
        ["/"] = "dashboard",
        ["/devices"] = "inventory",
        ["/device"] = "device",
        ["/new-device"] = "new-device",
        ["/authorization"] = "authorization",
        ["/import"] = "import",
        ["/late"] = "late",
        ["/unknown"] = "unknown",
        ["/authority"] = "authority",
        ["/audit"] = "audit",
        ["/profiles"] = "profiles",
        ["/services"] = "services",
        ["/settings"] = "settings",
        ["/backup"] = "backup",
        ["/profile"] = "profile-form",
    }.ToFrozenDictionary();

    /// <summary>Address of a topic, in the language of the interface.</summary>
    public static string Address(string topic) =>
        $"/manual/{(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fr" ? "fr" : "en")}.html#{topic}";
}

//===============================================================================================================
// Name        : Texts.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Texts of the installation assistants.
// Description : In the language of the thread, from Texts.resx and Texts.fr.resx.
//===============================================================================================================

using System.Globalization;
using System.Resources;

namespace AegisEST.Installation;

/// <summary>Texts shown to the administrator, in English or in French.</summary>
public static class Texts
{
    private static readonly ResourceManager Resources = new("AegisEST.Installation.Texts", typeof(Texts).Assembly);

    /// <summary>Finds a text, or gives <see langword="null"/> if none has this name.</summary>
    public static string? Find(string name) => Resources.GetString(name, CultureInfo.CurrentUICulture);

    /// <summary>Gives a text, with its values.</summary>
    /// <param name="name">Name in the resource files.</param>
    /// <param name="values">Values for <c>{0}</c>, <c>{1}</c> and so on.</param>
    public static string Get(string name, params object[] values)
    {
        var text = Find(name) ?? name;
        return values is [] ? text : string.Format(CultureInfo.CurrentCulture, text, values);
    }

    /// <summary>Explains a value that cannot be used.</summary>
    public static string Of(Problem problem)
    {
        ArgumentNullException.ThrowIfNull(problem);
        return Get($"Problem.{problem.Text}", problem.Value);
    }

    /// <summary>Explains the result of a check.</summary>
    public static string Of(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return Get($"Finding.{finding.Text}", finding.Values);
    }
}

//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the installation assistant.
// Description : Opens the window, or draws its pages for the tests.
// Usage       : AegisEST.Setup [--language <culture> | --pictures <folder>]
//===============================================================================================================

using System.Globalization;
using AegisEST.Installation;
using AegisEST.Setup;

internal static class Program
{
    /// <summary>The controls of Windows need a thread of this kind.</summary>
    [STAThread]
    private static int Main(string[] arguments)
    {
        ApplicationConfiguration.Initialize();
        if (arguments is ["--pictures", var folder])
        {
            return Pictures.Draw(folder);
        }

        if (arguments is ["--language", var language])
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(language);
            CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentUICulture;
        }

        try
        {
            Application.Run(new ServerWindow(ServerInstallation.Find()));
            return 0;
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            // Nothing is replaced while the current configuration cannot be read.
            MessageBox.Show(Texts.Get("Unreadable", e.Message), Texts.Get("Title"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}

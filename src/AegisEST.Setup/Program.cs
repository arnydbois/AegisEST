//===============================================================================================================
// Name        : Program.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Entry point of the installation assistant.
// Description : Opens the window, draws its pages for the tests, or works without a window for a deployment tool.
// Usage       : AegisEST.Setup [--domain] [--language <culture>]
//               AegisEST.Setup --pictures <folder>
//               AegisEST.Setup --unattended <settings> --report <file> [--check] [--strict] [--language <culture>]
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
        if (arguments.Contains(Unattended.Option))
        {
            return Unattended.RunAsync(arguments, Wizard.Programs, Console.Error).GetAwaiter().GetResult();
        }

        ApplicationConfiguration.Initialize();
        if (arguments is ["--pictures", var folder])
        {
            return Pictures.Draw(folder);
        }

        var domain = arguments is ["--domain", ..];
        if (domain)
        {
            arguments = arguments[1..];
        }

        if (arguments is ["--language", var language])
        {
            CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(language);
            CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentUICulture;
        }

        try
        {
            if ((domain ? new DomainWindow() : Choose()) is { } window)
            {
                Application.Run(window);
            }

            return 0;
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            // Nothing is replaced while the current configuration cannot be read.
            MessageBox.Show(Texts.Get("Unreadable", e.Message), Texts.Get("Title"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    /// <summary>Opens the assistant of the role installed on this server. With both roles, the administrator chooses.</summary>
    /// <returns>The window, or <see langword="null"/> if the administrator gave up.</returns>
    private static Wizard? Choose()
    {
        // The MSI writes each program in its own folder, next to the one of this program.
        var publisher = IsInstalled("publisher");
        var control = IsInstalled("control");
        if (!publisher && !control)
        {
            return new DomainWindow();
        }

        if (publisher && control)
        {
            var server = new TaskDialogCommandLinkButton(Texts.Get("Title"));
            var authority = new TaskDialogCommandLinkButton(Texts.Get("PublisherTitle"));
            var chosen = TaskDialog.ShowDialog(new()
            {
                Caption = "AegisEST",
                Heading = Texts.Get("Role"),
                Buttons = { server, authority, TaskDialogButton.Cancel },
                AllowCancel = true,
            });
            if (chosen == TaskDialogButton.Cancel)
            {
                return null;
            }

            publisher = chosen == authority;
        }

        var folder = ServerSettings.FolderFor(Wizard.Programs);
        return publisher ? new PublisherWindow(PublisherInstallation.Find(folder)) : new ServerWindow(ServerInstallation.Find(folder));

        static bool IsInstalled(string folder) => Directory.Exists(Path.Combine(AppContext.BaseDirectory, "..", folder));
    }
}

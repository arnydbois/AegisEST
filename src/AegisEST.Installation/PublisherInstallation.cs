//===============================================================================================================
// Name        : PublisherInstallation.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Prepares Windows for the CRL publisher.
// Description : Settings of the role, checks on the server of the authority, then the same steps as for the EST server,
//               without certificate and without port.
//===============================================================================================================

using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace AegisEST.Installation;

/// <summary>Settings of the <i>Publisher</i> role.</summary>
public sealed record PublisherSettings
{
    /// <summary>gMSA of the publisher, as <c>EXAMPLE\est-publish$</c>.</summary>
    public string PublisherAccount { get; init; } = "";

    /// <summary>Authority of this server, as <c>server\name of the authority</c>.</summary>
    public string Authority { get; init; } = "";

    /// <summary>Folder of the technical log.</summary>
    public string PublisherLogs { get; init; } = ServerSettings.DefaultFolder + @"\logs\publisher";

    /// <summary>Checks the values alone, without the server or the domain.</summary>
    public IReadOnlyList<Problem> Check() =>
    [
        .. Rules.CheckAccount(nameof(PublisherAccount), PublisherAccount),
        .. Rules.CheckAuthority(nameof(Authority), Authority),
        .. Rules.CheckFolders((nameof(PublisherLogs), PublisherLogs)),
    ];
}

/// <summary>Installation of the publisher on this computer.</summary>
[SupportedOSPlatform("windows")]
public sealed class PublisherInstallation
{
    private const string Publisher = "AegisEST.CrlPublisher";

    /// <summary>Where AD CS keeps the settings of the authorities of this server.</summary>
    private const string Authorities = @"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";

    private readonly string _folder;
    private readonly JsonObject _configuration;

    private PublisherInstallation(string folder, string? content)
    {
        _folder = folder;
        _configuration = JsonFile.Read(content, "publisher.json");
        Exists = content is not null;
        try
        {
            Settings = new()
            {
                PublisherAccount = WindowsServices.Find(Publisher)?.Account ?? "",
                Authority = JsonFile.Text(_configuration["authority"]?["adcs"]) ?? "",
                PublisherLogs = JsonFile.Text(_configuration["logs"]?["folder"]) ?? folder + @"\logs\publisher",
            };
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidDataException(Texts.Get("Error.BadFile", "publisher.json", e.Message), e);
        }
    }

    /// <summary>Whether a configuration exists already.</summary>
    public bool Exists { get; }

    /// <summary>Folder of the configuration file.</summary>
    public string Folder => _folder;

    /// <summary>Settings in use, or the usual ones.</summary>
    public PublisherSettings Settings { get; }

    /// <summary>Finds the current installation, even if its file is in another folder.</summary>
    /// <param name="folder">Folder of the configuration file.</param>
    /// <exception cref="InvalidDataException">The configuration file is not valid.</exception>
    public static PublisherInstallation Find(string folder = ServerSettings.DefaultFolder) =>
        new(folder, InstallationRun.ReadConfiguration(Publisher, folder, "publisher.json"));

    /// <summary>Lists the authorities of this server.</summary>
    public static IReadOnlyList<string> ListAuthorities()
    {
        using var authorities = Registry.LocalMachine.OpenSubKey(Authorities);
        return
        [
            .. (authorities?.GetSubKeyNames() ?? []).Select(name =>
            {
                using var authority = authorities!.OpenSubKey(name);
                return $@"{authority?.GetValue("CAServerName") ?? Environment.MachineName}\{authority?.GetValue("CommonName") ?? name}";
            }),
        ];
    }

    /// <summary>Checks the settings, with what this server already has.</summary>
    public IReadOnlyList<Problem> Check(PublisherSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return
        [
            .. settings.Check(),
            .. Rules.CheckContent(nameof(PublisherSettings.PublisherLogs), settings.PublisherLogs, Settings.PublisherLogs),
        ];
    }

    /// <summary>Checks what the other administrators had to prepare.</summary>
    public static IReadOnlyList<Finding> RunChecks(PublisherSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var findings = new List<Finding>();
        var account = ServerChecks.Account(settings.PublisherAccount, findings);
        if (account is null)
        {
            return findings;
        }

        ServerChecks.Try(findings, () => Rights(settings.Authority, account));
        return findings;
    }

    /// <summary>Lists the steps that have something to change, without changing anything.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="programs">Folder that holds the folder <c>publisher</c>.</param>
    /// <returns>Nothing if this server already has these settings, and its service runs.</returns>
    public IReadOnlyList<InstallationStep> Pending(PublisherSettings settings, string programs) =>
        PendingIn(Path.Combine(programs, "publisher"), settings);

    /// <summary>Does the same with the folder of the program itself.</summary>
    internal IReadOnlyList<InstallationStep> PendingIn(string program, PublisherSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var file = Path.Combine(_folder, "publisher.json");
        var account = WindowsRights.Resolve(settings.PublisherAccount);
        return InstallationRun.Complete(
            [
                (InstallationStep.Folders, !WindowsRights.IsClosed(_folder) || !WindowsRights.IsClosed(settings.PublisherLogs, account)),
                (InstallationStep.Configuration, !JsonFile.Says(file, Write(settings)) || !WindowsRights.IsReadOnlyFor(file, account)),
                (InstallationStep.Services, !WindowsServices.IsInstalled(
                    Publisher, InstallationRun.Command(Path.Combine(program, Publisher + ".exe"), file), settings.PublisherAccount)),
            ],
            WindowsServices.IsRunning(Publisher));
    }

    /// <summary>Applies the settings.</summary>
    /// <param name="settings">Settings, without any problem.</param>
    /// <param name="programs">Folder that holds the folder <c>publisher</c>.</param>
    /// <param name="progress">Receives each step when it begins.</param>
    /// <param name="cancellationToken">Stops the wait for the service.</param>
    /// <exception cref="InstallationException">A step failed.</exception>
    public Task ApplyAsync(
        PublisherSettings settings, string programs, IProgress<InstallationStep> progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(progress);
        return Check(settings).Count == 0
            ? ApplyInAsync(Path.Combine(programs, "publisher"), settings, progress, cancellationToken)
            : throw new ArgumentException("The settings have a problem.", nameof(settings));
    }

    /// <summary>Applies the settings, with the folder of the program itself.</summary>
    internal async Task ApplyInAsync(
        string program, PublisherSettings settings, IProgress<InstallationStep> progress, CancellationToken cancellationToken)
    {
        var file = Path.Combine(_folder, "publisher.json");
        await InstallationRun.RunAsync(progress, async begin =>
        {
            // Resolved before the service stops: a wrong name then changes nothing.
            var account = WindowsRights.Resolve(settings.PublisherAccount);

            begin(InstallationStep.Stop);
            WindowsServices.Stop(Publisher);

            begin(InstallationStep.Folders);
            WindowsRights.CloseFolder(_folder);
            WindowsRights.CloseFolder(settings.PublisherLogs, account);

            begin(InstallationStep.Configuration);
            WindowsRights.WriteFile(file, Write(settings), account);

            begin(InstallationStep.Services);
            WindowsServices.AllowLogOn(account);
            WindowsServices.Install(
                Publisher,
                "AegisEST: publishes the CRL as soon as a certificate is revoked.",
                InstallationRun.Command(Path.Combine(program, Publisher + ".exe"), file),
                settings.PublisherAccount);

            begin(InstallationStep.Start);
            await WindowsServices.StartAsync(Publisher, cancellationToken).ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    /// <summary>Reads what an account may do on an authority of this server.</summary>
    /// <param name="descriptor">Rights of the authority, as AD CS keeps them.</param>
    /// <param name="identities">Account and its groups.</param>
    /// <param name="account">Name of the account, to show.</param>
    internal static Finding Describe(byte[] descriptor, IReadOnlySet<SecurityIdentifier> identities, string account)
    {
        // Rights defined by Microsoft in MS-CSRA.
        const int manageAuthority = 0x1;
        const int manageCertificates = 0x2;
        var rights = DomainDirectory.Granted(descriptor, identities);
        return (rights & manageAuthority) == 0 ? new(FindingLevel.Warning, "NoManageCa", account)
            : (rights & manageCertificates) != 0 ? new(FindingLevel.Warning, "TooManyRights", account)
            : new(FindingLevel.Good, "GoodManageCa", account);
    }

    /// <summary>Checks that the account manages the authority, and nothing more.</summary>
    private static Finding Rights(string address, SecurityIdentifier account)
    {
        var name = ListAuthorities().ToList().FindIndex(a => a.Equals(address, StringComparison.OrdinalIgnoreCase));
        using var authorities = Registry.LocalMachine.OpenSubKey(Authorities);
        using var authority = name < 0 ? null : authorities!.OpenSubKey(authorities.GetSubKeyNames()[name]);
        return authority?.GetValue("Security") is not byte[] descriptor
            ? new(FindingLevel.Warning, "RemoteAuthority", address)
            : Describe(descriptor, DomainDirectory.Groups(account), account.Translate(typeof(NTAccount)).Value);
    }

    /// <summary>Gives the content of the configuration file with new values.</summary>
    private string Write(PublisherSettings settings)
    {
        var file = _configuration.DeepClone().AsObject();
        JsonFile.Part(file, "authority")["adcs"] = settings.Authority;
        JsonFile.Part(file, "logs")["folder"] = settings.PublisherLogs;
        return JsonFile.Write(file);
    }
}

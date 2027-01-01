//===============================================================================================================
// Name        : DomainSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Settings of the assistant that prepares the domain.
// Description : Names of the servers, of the accounts and of the groups, with the checks that need no directory.
//===============================================================================================================

using System.Net;
using System.Net.Sockets;

namespace AegisEST.Installation;

/// <summary>Group that receives a role.</summary>
/// <param name="Name">Name, with or without the domain in front.</param>
/// <param name="Exists">Whether the administrator chose an existing group, instead of a new one.</param>
public sealed record AccessGroup(string Name, bool Exists);

/// <summary>What a domain administrator wants to prepare.</summary>
public sealed record DomainSettings
{
    /// <summary>DNS name of the web interface, as <c>est.example.com</c>.</summary>
    public string WebName { get; init; } = "";

    /// <summary>IPv4 address of the EST server.</summary>
    public string WebAddress { get; init; } = "";

    /// <summary>Name of the computer that will be the EST server.</summary>
    public string EstServer { get; init; } = "";

    /// <summary>Name of the computer of the authority, where the publisher runs.</summary>
    public string AuthorityServer { get; init; } = "";

    /// <summary>gMSA of the control program.</summary>
    public string ControlName { get; init; } = "est-control";

    /// <summary>gMSA of the gateway.</summary>
    public string GatewayName { get; init; } = "est-gateway";

    /// <summary>gMSA of the CRL publisher.</summary>
    public string PublisherName { get; init; } = "est-publish";

    /// <summary>Group that reads everything.</summary>
    public AccessGroup ReaderGroup { get; init; } = new("AegisEST-Readers", false);

    /// <summary>Group that manages the devices.</summary>
    public AccessGroup OperatorGroup { get; init; } = new("AegisEST-Operators", false);

    /// <summary>Group that manages the profiles and the settings.</summary>
    public AccessGroup AdministratorGroup { get; init; } = new("AegisEST-Administrators", false);

    /// <summary>Checks the values alone, without the directory.</summary>
    public IReadOnlyList<Problem> Check()
    {
        var problems = new List<Problem>();
        if (!Rules.HostName().IsMatch(WebName))
        {
            problems.Add(new(nameof(WebName), "BadHostName"));
        }

        if (!Rules.IsAddress(WebAddress) || IPAddress.Parse(WebAddress).AddressFamily != AddressFamily.InterNetwork)
        {
            problems.Add(new(nameof(WebAddress), "BadAddress"));
        }

        foreach (var (setting, value) in new[] { (nameof(EstServer), EstServer), (nameof(AuthorityServer), AuthorityServer) })
        {
            if (!Rules.ComputerName().IsMatch(value))
            {
                problems.Add(new(setting, "BadComputer"));
            }
        }

        (string Setting, string Value)[] accounts =
            [(nameof(ControlName), ControlName), (nameof(GatewayName), GatewayName), (nameof(PublisherName), PublisherName)];
        for (var i = 0; i < accounts.Length; i++)
        {
            var (setting, value) = accounts[i];
            if (!Rules.ManagedName().IsMatch(value))
            {
                problems.Add(new(setting, "BadManagedName"));
            }
            else if (accounts[..i].Any(a => a.Value.Equals(value, StringComparison.OrdinalIgnoreCase)))
            {
                // Each program has its own rights on the authority.
                problems.Add(new(setting, "SharedAccount"));
            }
        }

        // The same group can have several roles, but a new group is made for one.
        foreach (var (setting, group) in new[]
        {
            (nameof(ReaderGroup), ReaderGroup), (nameof(OperatorGroup), OperatorGroup), (nameof(AdministratorGroup), AdministratorGroup),
        })
        {
            if (!Rules.GroupName().IsMatch(group.Name))
            {
                problems.Add(new(setting, "BadGroup"));
            }
        }

        return problems;
    }
}

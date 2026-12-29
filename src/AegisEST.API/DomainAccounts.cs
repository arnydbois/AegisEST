//===============================================================================================================
// Name        : DomainAccounts.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Checks a name and a password with the domain.
// Description : Asks the domain for a Kerberos ticket for AegisEST itself, then reads the ticket as if a browser had
//               sent it. NTLM is never used, and the password is neither kept nor written to the log.
//===============================================================================================================

using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Principal;

namespace AegisEST.API;

/// <summary>Knows whether a password is the one of an account.</summary>
public interface IDomainAccounts
{
    /// <summary>Checks a password. It can take the time of an exchange with the domain.</summary>
    /// <param name="name">Name as typed: <c>EXAMPLE\alice</c>, <c>alice@example.com</c> or <c>alice</c>.</param>
    /// <param name="password">Password.</param>
    /// <param name="server">Name of this server in the address that the person has opened.</param>
    DomainAnswer Check(string name, string password, string server);
}

/// <summary>What the domain answers about a name and a password.</summary>
public abstract record DomainAnswer
{
    private DomainAnswer()
    {
    }

    /// <summary>The password is right.</summary>
    /// <param name="Name">Name of the account in the domain.</param>
    /// <param name="Roles">Roles of the account, which can be none.</param>
    public sealed record Accepted(string Name, IReadOnlyList<Role> Roles) : DomainAnswer;

    /// <summary>The name or the password is wrong, or the account cannot be used.</summary>
    public sealed record Refused : DomainAnswer;

    /// <summary>The check was not possible.</summary>
    /// <param name="Reason">Reason, for the log.</param>
    public sealed record Unavailable(string Reason) : DomainAnswer;
}

/// <summary>Checks the passwords with Kerberos.</summary>
[SupportedOSPlatform("windows")]
internal sealed class KerberosAccounts(WindowsRoles roles) : IDomainAccounts
{
    private const string Kerberos = "Kerberos";

    /// <inheritdoc/>
    public DomainAnswer Check(string name, string password, string server)
    {
        try
        {
            // First half, what a browser does: the domain gives a ticket for this server only if the password is right.
            using var person = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                Package = Kerberos,
                Credential = Credential(name, password),
                TargetName = $"HTTP/{server}",
            });
            var ticket = person.GetOutgoingBlob([], out var status);
            if (status is NegotiateAuthenticationStatusCode.InvalidCredentials or NegotiateAuthenticationStatusCode.UnknownCredentials)
            {
                return new DomainAnswer.Refused();
            }

            if (ticket is null)
            {
                return new DomainAnswer.Unavailable($"no Kerberos ticket for HTTP/{server}: {status}");
            }

            // Second half, what the server does: only the account of this program can open the ticket. This proves that
            // the answer comes from the domain, and gives the groups of the person.
            using var service = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions { Package = Kerberos });
            service.GetOutgoingBlob(ticket, out status);
            return status == NegotiateAuthenticationStatusCode.Completed && service.RemoteIdentity is WindowsIdentity account
                ? new DomainAnswer.Accepted(account.Name, roles.Of(account))
                : new DomainAnswer.Unavailable($"the Kerberos ticket for HTTP/{server} was not accepted: {status}");
        }
        catch (Exception e) when (e is Win32Exception or AuthenticationException or InvalidOperationException)
        {
            return new DomainAnswer.Unavailable(e.Message);
        }
    }

    /// <summary>Separates the domain from the name. A name alone belongs to the domain of this program.</summary>
    private static NetworkCredential Credential(string name, string password) => name.Split('\\', 2) switch
    {
        [var domain, var account] => new(account, password, domain),
        _ when name.Contains('@', StringComparison.Ordinal) => new(name, password),
        _ => new(name, password, Environment.UserDomainName),
    };
}

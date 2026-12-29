//===============================================================================================================
// Name        : SessionOperations.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Operations to sign in and out.
// Description : The only operations open to someone who is not known yet. They are made for the web interface: a
//               program connects with its certificate or with Kerberos, without a session.
//===============================================================================================================

using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace AegisEST.API;

/// <summary>Operations about the session of the caller.</summary>
/// <param name="sessions">Sessions.</param>
/// <param name="attempts">Failed sign-ins.</param>
/// <param name="accounts">Check of the passwords. Without it, only certificates are accepted.</param>
/// <param name="kerberos">Whether the browser can also give the Windows session of its user.</param>
/// <param name="logger">Log of the program.</param>
internal sealed partial class SessionOperations(
    Sessions sessions, SignInAttempts attempts, IDomainAccounts? accounts, bool kerberos, ILogger<SessionOperations> logger)
{
    /// <summary>Longest name or password, in characters.</summary>
    private const int Longest = 256;

    /// <summary>Adds the operations.</summary>
    public void Map(RouteGroupBuilder api)
    {
        api.MapGet("/session", Get).WithName("getSession").WithTags("Caller").AllowAnonymous()
            .WithSummary("Tells whether the caller is known, and how it can sign in.");
        api.MapPost("/session", SignInAsync).WithName("signIn").WithTags("Caller").AllowAnonymous()
            .ProducesProblem(409).ProducesProblem(429).ProducesProblem(503)
            .WithSummary("Opens a session with the name and the password of a Windows account.");
        api.MapPost("/session/windows", (Delegate)UseWindowsAsync).WithName("signInWithWindows").WithTags("Caller").AllowAnonymous()
            .Produces<CallerView>().ProducesProblem(409)
            .WithSummary("Opens a session with Kerberos, from the Windows session of the person.");
        api.MapDelete("/session", SignOut).WithName("signOut").WithTags("Caller").AllowAnonymous()
            .WithSummary("Ends the session. Can be repeated.");
    }

    /// <summary>Describes a caller that is already known.</summary>
    internal static CallerView View(ClaimsPrincipal caller) =>
        new(caller.Identity!.Name!, caller.Roles(), caller.HasClaim(c => c.Type == Callers.Session));

    private Ok<SessionView> Get(HttpContext context) => TypedResults.Ok(new SessionView(
        context.User.Roles().Count > 0 ? View(context.User) : null, accounts is not null));

    /// <summary>Checks the password with the domain, unless there were too many failures.</summary>
    private async Task<Results<Ok<CallerView>, ProblemHttpResult>> SignInAsync(SignInRequest request, HttpContext context)
    {
        if (accounts is null)
        {
            return Problems.WindowsNotUsed;
        }

        // The name is written to the log. It cannot add a line to it.
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Length > Longest || request.Name.Any(char.IsControl)
            || request.Password.Length is 0 or > Longest)
        {
            return Problems.Invalid("A name and a password are required, with 256 characters at most.");
        }

        var name = request.Name.Trim();
        var address = context.Connection.RemoteIpAddress;
        if (attempts.Begin(name, address) is not { } attempt)
        {
            LogTooMany(logger, name, address);
            return Problems.TooManyAttempts;
        }

        // The answer of the domain can take seconds: it must not keep a thread of the server.
        var server = context.Request.Host.Host;
        switch (await Task.Run(() => accounts.Check(name, request.Password, server)).ConfigureAwait(false))
        {
            case DomainAnswer.Accepted accepted:
                attempts.Succeed(attempt);
                return Open(context, accepted.Name, accepted.Roles);
            case DomainAnswer.Unavailable unavailable:
                LogUnavailable(logger, name, address, unavailable.Reason);
                return Problems.DomainUnavailable;
            default:
                LogWrong(logger, name, address);
                return Problems.SignInRefused;
        }
    }

    /// <summary>Lets the browser use the Windows session. It may ask for a password in a window of its own.</summary>
    private async Task<IResult> UseWindowsAsync(HttpContext context)
    {
        if (!kerberos)
        {
            return Problems.WindowsNotUsed;
        }

        var result = await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return Results.Challenge(authenticationSchemes: [NegotiateDefaults.AuthenticationScheme]);
        }

        return result.Principal.HasClaim(c => c.Type == Callers.KerberosRequired)
            ? Problems.KerberosRequired
            : Open(context, result.Principal.Identity!.Name!, result.Principal.Roles()).Result;
    }

    /// <summary>Opens a session for a person whom the domain knows, if AegisEST gives them a role.</summary>
    private Results<Ok<CallerView>, ProblemHttpResult> Open(HttpContext context, string name, IReadOnlyList<Role> roles)
    {
        var address = context.Connection.RemoteIpAddress;
        if (roles.Count == 0)
        {
            LogNoRole(logger, name, address);
            return Problems.FromStatus(StatusCodes.Status403Forbidden);
        }

        LogOpened(logger, name, address);
        return TypedResults.Ok(View(sessions.Open(context, name, roles)));
    }

    private NoContent SignOut(HttpContext context)
    {
        sessions.Close(context);
        return TypedResults.NoContent();
    }

    [LoggerMessage(EventId = 143, Level = LogLevel.Information, Message = "{Name}, from {Address}, has signed in")]
    private static partial void LogOpened(ILogger logger, string name, IPAddress? address);

    [LoggerMessage(EventId = 144, Level = LogLevel.Warning,
        Message = "The domain refused the name or the password of {Name}, from {Address}")]
    private static partial void LogWrong(ILogger logger, string name, IPAddress? address);

    [LoggerMessage(EventId = 145, Level = LogLevel.Warning,
        Message = "{Name}, from {Address}, must wait after too many failed sign-ins")]
    private static partial void LogTooMany(ILogger logger, string name, IPAddress? address);

    [LoggerMessage(EventId = 146, Level = LogLevel.Error,
        Message = "The password of {Name}, from {Address}, could not be checked: {Reason}")]
    private static partial void LogUnavailable(ILogger logger, string name, IPAddress? address, string reason);

    [LoggerMessage(EventId = 147, Level = LogLevel.Warning,
        Message = "{Name}, from {Address}, has the right password but no role")]
    private static partial void LogNoRole(ILogger logger, string name, IPAddress? address);
}

//===============================================================================================================
// Name        : Sessions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Sessions of the web interface.
// Description : - Keeps who has signed in, in memory only: a restart ends every session.
//               - Recognizes a session by a random number in a cookie.
//               - Counts the failed sign-ins, so that nobody can try many passwords.
//===============================================================================================================

using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AegisEST.API;

/// <summary>People who have signed in.</summary>
internal sealed class Sessions(TimeProvider clock)
{
    /// <summary>
    /// Name of the cookie. With this prefix, a browser only accepts it over HTTPS, from this server and for all of it.
    /// </summary>
    private const string CookieName = "__Host-aegisest";

    /// <summary>Longest time without a request.</summary>
    private static readonly TimeSpan Idle = TimeSpan.FromMinutes(30);

    /// <summary>Longest session. A change of group takes effect at the next one.</summary>
    private static readonly TimeSpan Longest = TimeSpan.FromHours(8);

    private static readonly CookieOptions Protection = new()
    {
        Path = "/",
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
    };

    /// <summary>
    /// Sessions by the hash of their number, so that the time taken to search says nothing about a number.
    /// </summary>
    private readonly ConcurrentDictionary<string, Session> _sessions = new();

    /// <summary>Opens a session, in place of the one that this browser could have.</summary>
    public ClaimsPrincipal Open(HttpContext context, string name, IReadOnlyList<Role> roles)
    {
        var now = clock.GetUtcNow();
        Forget(context);
        foreach (var (old, session) in _sessions)
        {
            if (!session.IsValid(now))
            {
                _sessions.TryRemove(old, out _);
            }
        }

        var number = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var caller = Callers.Create(name, roles, Callers.Session);
        _sessions[Hash(number)] = new(caller, now) { UsedAt = now };
        context.Response.Cookies.Append(CookieName, number, Protection);
        return caller;
    }

    /// <summary>Finds who sends a request, and extends the session.</summary>
    public ClaimsPrincipal? Find(HttpContext context)
    {
        var now = clock.GetUtcNow();
        if (Key(context) is not { } key || !_sessions.TryGetValue(key, out var session) || !session.IsValid(now))
        {
            return null;
        }

        session.UsedAt = now;
        return session.Caller;
    }

    /// <summary>Ends the session of this browser, if there is one.</summary>
    public void Close(HttpContext context)
    {
        Forget(context);
        context.Response.Cookies.Delete(CookieName, Protection);
    }

    private static string? Key(HttpContext context) =>
        context.Request.Cookies.TryGetValue(CookieName, out var number) ? Hash(number) : null;

    private static string Hash(string number) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(number)));

    /// <summary>Removes the session of this browser from the memory.</summary>
    private void Forget(HttpContext context)
    {
        if (Key(context) is { } key)
        {
            _sessions.TryRemove(key, out _);
        }
    }

    /// <summary>A session.</summary>
    private sealed class Session(ClaimsPrincipal caller, DateTimeOffset openedAt)
    {
        public ClaimsPrincipal Caller => caller;

        public DateTimeOffset UsedAt { get; set; }

        public bool IsValid(DateTimeOffset now) => now < openedAt + Longest && now < UsedAt + Idle;
    }
}

/// <summary>
/// Identifies the browsers that have a session. It is also what answers to the web interface without one: this answer
/// does not name Kerberos, so that the browser does not ask for a password in a window of its own.
/// </summary>
internal sealed class SessionIdentification(
    Sessions sessions, IOptionsMonitor<AuthenticationSchemeOptions> options, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, NullLoggerFactory.Instance, encoder)
{
    /// <summary>Name of this scheme.</summary>
    public const string Name = "Session";

    /// <summary>Gives the name and the roles of the person who signed in.</summary>
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(
        sessions.Find(Context) is { } caller ? AuthenticateResult.Success(new(caller, Name)) : AuthenticateResult.NoResult());
}

/// <summary>Failed sign-ins of the last minutes, by account and by computer.</summary>
internal sealed class SignInAttempts(TimeProvider clock)
{
    /// <summary>
    /// Failures of one account before it must wait. A domain often locks an account after 5: a stranger must not be
    /// able to do it from here.
    /// </summary>
    private const int MostForAccount = 4;

    /// <summary>Failures of one computer, whatever the accounts.</summary>
    private const int MostForAddress = 20;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private readonly Lock _lock = new();
    private readonly List<Attempt> _attempts = [];

    /// <summary>
    /// Counts an attempt as a failure before the check, so that attempts at the same time are all counted.
    /// </summary>
    /// <returns>Nothing if there were too many failures.</returns>
    public Attempt? Begin(string name, IPAddress? address)
    {
        // The same account can be written EXAMPLE\alice, alice@example.com or alice.
        var account = Fold(name[(name.IndexOf('\\', StringComparison.Ordinal) + 1)..].Split('@')[0]);
        lock (_lock)
        {
            var now = clock.GetUtcNow();
            _attempts.RemoveAll(a => a.At + Window <= now);
            if (_attempts.Count(a => a.Account == account) >= MostForAccount
                || _attempts.Count(a => Equals(a.Address, address)) >= MostForAddress)
            {
                return null;
            }

            var attempt = new Attempt(account, address, now);
            _attempts.Add(attempt);
            return attempt;
        }
    }

    /// <summary>Forgets the failures of an account whose person has given the right password.</summary>
    public void Succeed(Attempt attempt)
    {
        lock (_lock)
        {
            _attempts.RemoveAll(a => a.Account == attempt.Account);
        }
    }

    /// <summary>
    /// Writes a name in one way. A domain can ignore the case, the accents and the width of the letters: each way to
    /// write the same name must not give more attempts.
    /// </summary>
    private static string Fold(string name) => string.Concat(name.Normalize(NormalizationForm.FormKD)
        .Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)).ToUpperInvariant();

    /// <summary>An attempt.</summary>
    public sealed record Attempt(string Account, IPAddress? Address, DateTimeOffset At);
}

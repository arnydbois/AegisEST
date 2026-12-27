//===============================================================================================================
// Name        : AdministrationOptions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Settings of the administration API.
// Description : "administration" part of control.json: listening address, certificate, roles of the Windows
//               accounts, and programs that connect with a certificate.
//===============================================================================================================

using AegisEST.Security;

namespace AegisEST.API;

/// <summary>What an operator or a program may do. A person can have several roles.</summary>
public enum Role
{
    /// <summary>Reads everything.</summary>
    Reader,

    /// <summary>Also manages the devices: codes, bans and their end.</summary>
    Operator,

    /// <summary>Also manages the profiles and settings, but not the devices.</summary>
    Administrator,
}

/// <summary>Configuration of the administration API.</summary>
public sealed record AdministrationOptions
{
    /// <summary>Address and port, such as <c>192.0.2.1:8444</c>, on the administration network.</summary>
    public required string Listen { get; init; }

    /// <summary>Certificate of the server.</summary>
    public required CertificateOptions Certificate { get; init; }

    /// <summary>
    /// Windows accounts or groups that have each role, such as <c>EXAMPLE\pki-operators</c>. They connect with Kerberos.
    /// </summary>
    public IReadOnlyDictionary<Role, IReadOnlyList<string>> Roles { get; init; } =
        new Dictionary<Role, IReadOnlyList<string>>();

    /// <summary>Programs that connect with a certificate.</summary>
    public IReadOnlyList<ClientOptions> Clients { get; init; } = [];
}

/// <summary>A program that connects with a certificate.</summary>
public sealed record ClientOptions
{
    /// <summary>Name shown in the audit log.</summary>
    public required string Name { get; init; }

    /// <summary>Fingerprint of its certificate, such as <c>sha-256:0A:1B:…</c>.</summary>
    public required string Fingerprint { get; init; }

    /// <summary>Roles.</summary>
    public required IReadOnlyList<Role> Roles { get; init; }
}

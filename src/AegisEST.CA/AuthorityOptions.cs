//===============================================================================================================
// Name        : AuthorityOptions.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Address of the authority in the configuration files.
// Description : Shared by the gateway, the control program and the publisher.
//===============================================================================================================

namespace AegisEST.CA;

/// <summary>Address of the authority, in the configuration files.</summary>
public sealed record AuthorityOptions
{
    /// <summary>AD CS authority, as <c>server\name of the authority</c>.</summary>
    public required string Adcs { get; init; }
}

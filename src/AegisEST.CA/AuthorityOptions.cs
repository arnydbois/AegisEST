namespace AegisEST.CA;

/// <summary>Address of the authority, in the configuration files.</summary>
public sealed record AuthorityOptions
{
    /// <summary>AD CS authority, as <c>server\name of the authority</c>.</summary>
    public required string Adcs { get; init; }
}

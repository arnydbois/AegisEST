//===============================================================================================================
// Name        : EstPathTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the paths of the EST requests.
// Description : Operations, labels, and paths that must be refused.
// Usage       : dotnet run --project tests/Protocol -- -class AegisEST.Tests.Protocol.EstPathTests
//===============================================================================================================

using AegisEST.Protocol;

namespace AegisEST.Tests.Protocol;

/// <summary>Paths of the EST requests, with and without a label.</summary>
public class EstPathTests
{
    [Theory, Trait("Requirement", "T-08"), Trait("Requirement", "T-09")]
    [InlineData("/.well-known/est/cacerts", EstOperation.CaCerts, null)]
    [InlineData("/.well-known/est/simpleenroll", EstOperation.SimpleEnroll, null)]
    [InlineData("/.well-known/est/web/simplereenroll", EstOperation.SimpleReenroll, "web")]
    [InlineData("/.well-known/est/dot1x-2/csrattrs", EstOperation.CsrAttrs, "dot1x-2")]
    public void T08_T09_paths_with_and_without_a_label(string path, EstOperation operation, string? label)
    {
        Assert.True(EstPath.TryParse(path, out var result));
        Assert.Equal(new EstPath(operation, label), result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("/")]
    [InlineData("/.well-known/est")]
    [InlineData("/.well-known/est/")]
    [InlineData("/.well-known/est/unknown")]
    [InlineData("/.well-known/est/CACERTS")]
    [InlineData("/.well-known/est/cacerts/")]
    [InlineData("/.well-known/est//cacerts")]
    [InlineData("/.well-known/est/a/b/cacerts")]
    [InlineData("/.well-known/est/../cacerts")]
    [InlineData("/.well-known/est/a%2Fb/cacerts")]
    public void Other_paths_are_refused(string? path) => Assert.False(EstPath.TryParse(path, out _));

    [Theory, Trait("Requirement", "T-10")]
    [InlineData("cacerts")]
    [InlineData("simpleenroll")]
    [InlineData("ServerKeyGen")]
    public void T10_a_label_is_not_an_operation(string label)
    {
        Assert.False(EstPath.IsValidLabel(label));
        Assert.False(EstPath.TryParse($"/.well-known/est/{label}/cacerts", out _));
    }
}

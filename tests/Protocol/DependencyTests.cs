//===============================================================================================================
// Name        : DependencyTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the dependencies of the gateway.
// Description : The program that the devices reach must have no code to open the database or to revoke.
// Usage       : dotnet run --project tests/Protocol -- -class AegisEST.Tests.Protocol.DependencyTests
//===============================================================================================================

namespace AegisEST.Tests.Protocol;

/// <summary>What the gateway cannot do because it does not have the code: the limits of its role.</summary>
public class DependencyTests
{
    [Fact]
    public void Module_depends_only_on_the_platform()
    {
        var references = typeof(AegisEST.Protocol.EstPath).Assembly.GetReferencedAssemblies();
        Assert.All(references, r => Assert.StartsWith("System.", r.Name));
    }

    [Theory]
    [InlineData("AegisEST.Storage")]
    [InlineData("AegisEST.Revocation")]
    [InlineData("AegisEST.API")]
    public void Gateway_has_no_access_to(string module)
    {
        var references = typeof(AegisEST.Gateway.EstHandler).Assembly.GetReferencedAssemblies();
        Assert.DoesNotContain(references, r => r.Name == module);
    }
}

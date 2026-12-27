//===============================================================================================================
// Name        : DependencyTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Test of the dependencies of the security checks.
// Description : The module must only use the platform.
// Usage       : dotnet run --project tests/Security -- -class AegisEST.Tests.Security.DependencyTests
//===============================================================================================================

namespace AegisEST.Tests.Security;

/// <summary>
/// This module reads what comes from the network: it must not depend on anything outside the platform.
/// </summary>
public class DependencyTests
{
    [Fact]
    public void Module_depends_only_on_the_platform()
    {
        var references = typeof(AegisEST.Security.RequestPolicy).Assembly.GetReferencedAssemblies();
        Assert.All(references, r => Assert.StartsWith("System.", r.Name));
    }
}

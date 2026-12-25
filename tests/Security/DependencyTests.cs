namespace AegisEST.Tests.Security;

public class DependencyTests
{
    [Fact]
    public void Module_depends_only_on_the_platform()
    {
        var references = typeof(AegisEST.Security.RequestPolicy).Assembly.GetReferencedAssemblies();
        Assert.All(references, r => Assert.StartsWith("System.", r.Name));
    }
}

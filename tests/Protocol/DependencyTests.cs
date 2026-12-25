namespace AegisEST.Tests.Protocol;

public class DependencyTests
{
    [Fact]
    public void Module_depends_only_on_the_platform()
    {
        var references = typeof(AegisEST.Protocol.EstPath).Assembly.GetReferencedAssemblies();
        Assert.All(references, r => Assert.StartsWith("System.", r.Name));
    }
}

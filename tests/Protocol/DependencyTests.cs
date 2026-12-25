namespace AegisEST.Tests.Protocol;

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

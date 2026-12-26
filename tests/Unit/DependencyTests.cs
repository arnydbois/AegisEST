namespace AegisEST.Tests.Unit;

public class DependencyTests
{
    [Fact]
    public void Decisions_do_not_depend_on_a_particular_authority_or_database()
    {
        var references = typeof(AegisEST.Enrollment.EnrollmentService).Assembly.GetReferencedAssemblies()
            .Select(r => r.Name!).Where(n => !n.StartsWith("System.", StringComparison.Ordinal));
        string[] allowed = ["AegisEST.Audit", "AegisEST.CA", "AegisEST.Inventory", "AegisEST.Protocol", "AegisEST.Security"];
        Assert.All(references, r => Assert.Contains(r, allowed));
    }
}

//===============================================================================================================
// Name        : DependencyTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Test of the dependencies of the decisions.
// Description : They must depend neither on AD CS nor on SQLite.
// Usage       : dotnet run --project tests/Unit -- -class AegisEST.Tests.Unit.DependencyTests
//===============================================================================================================

namespace AegisEST.Tests.Unit;

/// <summary>The decisions must stay usable with another authority and another database.</summary>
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

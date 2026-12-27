//===============================================================================================================
// Name        : EventNumberTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Test of the numbers of the log messages.
// Description : Each message needs a number of its own that the Windows event log can show.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.EventNumberTests
//===============================================================================================================

using System.Reflection;
using Microsoft.Extensions.Logging;

namespace AegisEST.Tests.Integration;

/// <summary>
/// The Windows event log only shows a text for numbers up to 65535. Without a number of our own, the compiler chooses a
/// larger one.
/// </summary>
public sealed class EventNumberTests
{
    [Fact]
    public void Each_message_has_its_own_small_number()
    {
        Type[] modules =
        [
            typeof(Service.ControlHost), typeof(Gateway.GatewayHost), typeof(CrlPublisher.PublisherHost),
            typeof(CA.ADCS.AdcsIssuer), typeof(API.AdministrationHost),
        ];
        var numbers = modules.SelectMany(m => m.Assembly.GetTypes())
            .SelectMany(t => t.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
            .Select(m => m.GetCustomAttribute<LoggerMessageAttribute>()).OfType<LoggerMessageAttribute>()
            .Select(a => a.EventId).ToList();
        Assert.NotEmpty(numbers);
        Assert.All(numbers, n => Assert.InRange(n, 1, 65535));
        Assert.Equal(numbers.Count, numbers.Distinct().Count());
    }
}

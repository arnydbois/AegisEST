//===============================================================================================================
// Name        : LabServices.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Simulated Windows services.
// Description : A stopped gateway that can be restarted, and a control program that cannot.
//===============================================================================================================

using AegisEST.API;

namespace AegisEST.Tests.Integration;

/// <summary>Services of a server that does not exist.</summary>
internal sealed class LabServices : IServiceManager
{
    /// <summary>Services that were restarted.</summary>
    public List<ManagedService> Restarted { get; } = [];

    /// <summary>Failure of the next restarts, chosen by the test.</summary>
    public ServiceRestartException? Failure { get; set; }

    public IReadOnlyList<ServiceView> List() =>
    [
        new(ManagedService.Gateway, "AegisEST.Gateway", ManagedServiceState.Stopped, CanRestart: true),
        new(ManagedService.Control, "AegisEST.Service", ManagedServiceState.Running, CanRestart: false),
    ];

    public Task RestartAsync(ManagedService service, CancellationToken cancellationToken)
    {
        if (Failure is not null)
        {
            throw Failure;
        }

        Restarted.Add(service);
        return Task.CompletedTask;
    }
}

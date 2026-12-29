//===============================================================================================================
// Name        : IServiceManager.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : State and restart of the programs of AegisEST.
// Description : What the API needs from the operating system. The control program implements it on Windows.
//===============================================================================================================

namespace AegisEST.API;

/// <summary>Program of AegisEST that runs as a service on this server.</summary>
public enum ManagedService
{
    /// <summary>Gateway, which answers the devices.</summary>
    Gateway,

    /// <summary>Control program, which serves this API and the web interface.</summary>
    Control,
}

/// <summary>State of a service.</summary>
public enum ManagedServiceState
{
    /// <summary>It runs.</summary>
    Running,

    /// <summary>It does not run.</summary>
    Stopped,

    /// <summary>It is starting.</summary>
    Starting,

    /// <summary>It is stopping.</summary>
    Stopping,

    /// <summary>There is no service with this name on this server.</summary>
    NotInstalled,

    /// <summary>The system did not give its state.</summary>
    Unknown,
}

/// <summary>A service of AegisEST.</summary>
/// <param name="Id">Identifier in the addresses of the API.</param>
/// <param name="Name">Name in the system.</param>
/// <param name="State">State.</param>
/// <param name="CanRestart">Whether the control program has what it needs to restart it.</param>
public sealed record ServiceView(ManagedService Id, string Name, ManagedServiceState State, bool CanRestart);

/// <summary>Reads and restarts the services of this server.</summary>
public interface IServiceManager
{
    /// <summary>Reads the state of every service.</summary>
    IReadOnlyList<ServiceView> List();

    /// <summary>
    /// Restarts a service, or starts it if it is stopped. For the control program, returns before the restart, so that
    /// the caller receives an answer.
    /// </summary>
    /// <exception cref="ServiceRestartException">The service did not stop or did not start.</exception>
    Task RestartAsync(ManagedService service, CancellationToken cancellationToken);
}

/// <summary>A service could not be restarted.</summary>
/// <param name="message">What failed.</param>
/// <param name="cause">Error of the system.</param>
public sealed class ServiceRestartException(string message, Exception cause) : Exception(message, cause);

//===============================================================================================================
// Name        : WindowsServiceManager.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : State and restart of the Windows services of AegisEST.
// Description : - The gateway is stopped, then started: the account of the control program needs these two rights on it.
//               - The control program cannot start itself: it ends as after a failure, and Windows starts it again. This is
//                 refused unless the recovery of the service is set to do it.
//===============================================================================================================

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.ServiceProcess;
using AegisEST.API;

namespace AegisEST.Service;

/// <summary>Uses the service control manager of Windows.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsServiceManager(TimeProvider clock) : IServiceManager
{
    // Rights and constants of the Windows API.
    private const int Connect = 0x0001;
    private const int QueryConfiguration = 0x0001;
    private const int StartAndStop = 0x0010 | 0x0020;
    private const int FailureActions = 2;
    private const int RestartAction = 1;

    /// <summary>Longest wait for a stop, then for a start.</summary>
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(30);

    /// <summary>Time left to the answer to reach the administrator before the control program ends.</summary>
    private static readonly TimeSpan Farewell = TimeSpan.FromSeconds(1);

    public IReadOnlyList<ServiceView> List() => [.. Enum.GetValues<ManagedService>().Select(Read)];

    public async Task RestartAsync(ManagedService service, CancellationToken cancellationToken)
    {
        if (service == ManagedService.Control)
        {
            // Not awaited: the answer leaves first. An ordinary stop would be a wish of an administrator for Windows,
            // which would not start the service again.
            _ = Task.Delay(Farewell, clock, CancellationToken.None).ContinueWith(
                _ => Environment.Exit(1), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            return;
        }

        // The waits of this class block their thread.
        await Task.Run(() => Restart(Name(service)), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Name of a service, as in the installation guide.</summary>
    private static string Name(ManagedService service) =>
        service == ManagedService.Gateway ? "AegisEST.Gateway" : "AegisEST.Service";

    /// <summary>Stops a service if it runs, then starts it.</summary>
    private static void Restart(string name)
    {
        using var controller = new ServiceController(name);
        try
        {
            if (controller.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
            {
                controller.WaitForStatus(ServiceControllerStatus.Running, Longest);
                controller.Stop(stopDependentServices: false);
            }

            controller.WaitForStatus(ServiceControllerStatus.Stopped, Longest);
            controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, Longest);
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception or System.ServiceProcess.TimeoutException)
        {
            throw new ServiceRestartException($"The service {name} did not restart.", e);
        }
    }

    /// <summary>Reads a service.</summary>
    private static ServiceView Read(ManagedService service)
    {
        var name = Name(service);
        using var controller = new ServiceController(name);
        try
        {
            var state = controller.Status switch
            {
                ServiceControllerStatus.Running => ManagedServiceState.Running,
                ServiceControllerStatus.Stopped => ManagedServiceState.Stopped,
                ServiceControllerStatus.StartPending => ManagedServiceState.Starting,
                ServiceControllerStatus.StopPending => ManagedServiceState.Stopping,
                _ => ManagedServiceState.Unknown,
            };
            return new(service, name, state, service == ManagedService.Control ? IsStartedAgain(name) : CanStartAndStop(name));
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            const int doesNotExist = 1060;
            var missing = (e as Win32Exception ?? e.InnerException as Win32Exception)?.NativeErrorCode == doesNotExist;
            return new(service, name, missing ? ManagedServiceState.NotInstalled : ManagedServiceState.Unknown, CanRestart: false);
        }
    }

    /// <summary>Whether this account may stop and start a service.</summary>
    private static bool CanStartAndStop(string name) => WithService(name, StartAndStop, _ => true);

    /// <summary>Whether Windows starts a service again after each failure.</summary>
    private static bool IsStartedAgain(string name) => WithService(name, QueryConfiguration, service =>
    {
        QueryServiceConfig2(service, FailureActions, 0, 0, out var size);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceConfig2(service, FailureActions, buffer, size, out _))
            {
                return false;
            }

            // The last action is repeated for the following failures, so all of them must be a restart.
            var recovery = Marshal.PtrToStructure<Recovery>(buffer);
            return recovery.Count > 0 && Enumerable.Range(0, recovery.Count).All(
                i => Marshal.ReadInt32(recovery.Actions, i * Marshal.SizeOf<RecoveryAction>()) == RestartAction);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    });

    /// <summary>Opens a service with some rights. A refusal gives <see langword="false"/>.</summary>
    private static bool WithService(string name, int rights, Func<nint, bool> use)
    {
        var manager = OpenSCManager(null, null, Connect);
        if (manager == 0)
        {
            return false;
        }

        try
        {
            var service = OpenService(manager, name, rights);
            if (service == 0)
            {
                return false;
            }

            try
            {
                return use(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenSCManagerW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint OpenSCManager(string? machine, string? database, int rights);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenServiceW", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint OpenService(nint manager, string name, int rights);

    [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfig2W", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig2(nint service, int level, nint buffer, int size, out int needed);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint handle);

    /// <summary>SERVICE_FAILURE_ACTIONS of the Windows API.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Recovery
    {
        public int ResetPeriod;
        public nint RestartMessage;
        public nint Command;
        public int Count;
        public nint Actions;
    }

    /// <summary>SC_ACTION of the Windows API.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct RecoveryAction
    {
        public int Type;
        public int Delay;
    }
}

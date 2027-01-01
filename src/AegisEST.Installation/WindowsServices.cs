//===============================================================================================================
// Name        : WindowsServices.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Creates and changes the Windows services of AegisEST.
// Description : Program, account, restart after a failure, and rights on a service. .NET can only start and stop a
//               service, so the rest uses the functions of Windows.
//===============================================================================================================

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;

namespace AegisEST.Installation;

/// <summary>Current settings of a service.</summary>
/// <param name="Command">Program and its arguments.</param>
/// <param name="Account">Account of the service.</param>
internal sealed record InstalledService(string Command, string Account)
{
    /// <summary>Configuration file given to the program, if it is written in the command.</summary>
    public string? ConfigurationFile
    {
        get
        {
            const string option = "--config ";
            var start = Command.IndexOf(option, StringComparison.Ordinal);
            if (start < 0)
            {
                return null;
            }

            var value = Command[(start + option.Length)..].Trim();
            return value.StartsWith('"') ? value.Split('"')[1] : value.Split(' ')[0];
        }
    }
}

/// <summary>Services of this computer.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsServices
{
    // Rights and constants of the Windows API.
    private const int ConnectAndCreate = 0x0001 | 0x0002;
    private const int AllAccess = 0xF01FF;
    private const int OwnProcess = 0x10;
    private const int Automatic = 2;
    private const int NormalError = 1;
    private const int Description = 1;
    private const int FailureActions = 2;
    private const int RestartAction = 1;
    private const int Dacl = 4;

    /// <summary>Delay before a restart, in milliseconds.</summary>
    private const int RestartDelay = 5000;

    /// <summary>Time without a failure after which Windows counts from zero again, in seconds.</summary>
    private const int ResetPeriod = 86400;

    private const int DoesNotExist = 1060;

    /// <summary>To read the state, start and stop, and nothing else.</summary>
    private const int QueryStartStop = 0x0004 | 0x0010 | 0x0020;

    /// <summary>Longest wait for a start or a stop.</summary>
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(60);

    /// <summary>Reads a service, or gives <see langword="null"/> if it does not exist.</summary>
    public static InstalledService? Find(string name)
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return key?.GetValue("ImagePath") is string command ? new(command, key.GetValue("ObjectName") as string ?? "") : null;
    }

    /// <summary>Creates a service, or changes its program and its account. It starts with Windows.</summary>
    /// <param name="name">Name.</param>
    /// <param name="description">What it does, shown in the Services console.</param>
    /// <param name="command">Program between quotes, and its arguments.</param>
    /// <param name="account">gMSA, or another account without a password.</param>
    public static void Install(string name, string description, string command, string account)
    {
        var manager = OpenSCManager(null, null, ConnectAndCreate);
        Check(manager != 0);
        try
        {
            var service = OpenService(manager, name, AllAccess);
            if (service == 0)
            {
                Check(Marshal.GetLastPInvokeError() == DoesNotExist);
                service = CreateService(
                    manager, name, name, AllAccess, OwnProcess, Automatic, NormalError, command, null, 0, null, account, null);
                Check(service != 0);
            }
            else
            {
                Use(service, s => Check(ChangeServiceConfig(
                    s, OwnProcess, Automatic, NormalError, command, null, 0, null, account, null, null)));
                service = OpenService(manager, name, AllAccess);
                Check(service != 0);
            }

            Use(service, s =>
            {
                var text = new ServiceDescription { Text = description };
                Check(ChangeServiceConfig2(s, Description, ref text));
            });
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    /// <summary>Whether a service already has this program and this account, and starts with Windows.</summary>
    public static bool IsInstalled(string name, string command, string account)
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return Find(name) is { } found && key?.GetValue("Start") is Automatic
            && found.Command.Equals(command, StringComparison.OrdinalIgnoreCase)
            && found.Account.Equals(account, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Whether a service runs, or is starting.</summary>
    public static bool IsRunning(string name)
    {
        if (Find(name) is null)
        {
            return false;
        }

        using var controller = new ServiceController(name);
        return controller.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending;
    }

    /// <summary>Whether Windows already starts a service again after each failure.</summary>
    public static bool RestartsAfterFailure(string name)
    {
        // SERVICE_FAILURE_ACTIONS as Windows keeps it: five numbers, then the type and the delay of each action.
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return key?.GetValue("FailureActions") is byte[] { Length: >= 44 } content
            && BitConverter.ToInt32(content, 0) == ResetPeriod && BitConverter.ToInt32(content, 12) == 3
            && Enumerable.Range(0, 3).All(i => BitConverter.ToInt32(content, 20 + (8 * i)) == RestartAction
                && BitConverter.ToInt32(content, 24 + (8 * i)) == RestartDelay);
    }

    /// <summary>Has Windows start a service again after each failure, 5 seconds later.</summary>
    public static void RestartAfterFailure(string name) => WithService(name, service =>
    {
        var action = new RecoveryAction { Type = RestartAction, Delay = RestartDelay };
        var size = Marshal.SizeOf<RecoveryAction>();
        var actions = Marshal.AllocHGlobal(3 * size);
        try
        {
            for (var i = 0; i < 3; i++)
            {
                Marshal.StructureToPtr(action, actions + (i * size), fDeleteOld: false);
            }

            var recovery = new Recovery { ResetPeriod = ResetPeriod, Count = 3, Actions = actions };
            Check(ChangeServiceConfig2(service, FailureActions, ref recovery));
        }
        finally
        {
            Marshal.FreeHGlobal(actions);
        }
    });

    /// <summary>Lets one account start and stop a service. The same right of a previous account is removed.</summary>
    public static void AllowRestart(string name, SecurityIdentifier account) => WithService(name, service =>
    {
        var descriptor = Rights(service);
        var rights = descriptor.DiscretionaryAcl!;
        for (var i = rights.Count - 1; i >= 0; i--)
        {
            if (rights[i] is CommonAce { AceQualifier: AceQualifier.AccessAllowed, AccessMask: QueryStartStop })
            {
                rights.RemoveAce(i);
            }
        }

        rights.InsertAce(
            rights.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, QueryStartStop, account, isCallback: false, opaque: null));
        var changed = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(changed, 0);
        Check(SetServiceObjectSecurity(service, Dacl, changed));
    });

    /// <summary>Whether this account, and no other one, was already let in by <see cref="AllowRestart"/>.</summary>
    public static bool MayRestart(string name, SecurityIdentifier account)
    {
        var allowed = false;
        WithService(name, service => allowed = Rights(service).DiscretionaryAcl!.OfType<CommonAce>()
            .Where(a => a is { AceQualifier: AceQualifier.AccessAllowed, AccessMask: QueryStartStop })
            .Select(a => a.SecurityIdentifier).SequenceEqual([account]));
        return allowed;
    }

    /// <summary>Reads the rights on a service.</summary>
    private static RawSecurityDescriptor Rights(nint service)
    {
        QueryServiceObjectSecurity(service, Dacl, null, 0, out var size);
        var current = new byte[size];
        Check(QueryServiceObjectSecurity(service, Dacl, current, size, out _));
        return new(current, 0);
    }

    /// <summary>Lets an account run a service, as the Services console does.</summary>
    public static void AllowLogOn(SecurityIdentifier account)
    {
        const int createAccountAndLookUp = 0x0010 | 0x0800;
        const string right = "SeServiceLogonRight";
        var attributes = new LsaAttributes { Length = Marshal.SizeOf<LsaAttributes>() };
        CheckStatus(LsaOpenPolicy(0, ref attributes, createAccountAndLookUp, out var policy));
        try
        {
            var sid = new byte[account.BinaryLength];
            account.GetBinaryForm(sid, 0);
            LsaString[] rights = [new() { Length = (ushort)(2 * right.Length), MaximumLength = (ushort)(2 * (right.Length + 1)), Text = right }];
            CheckStatus(LsaAddAccountRights(policy, sid, rights, 1));
        }
        finally
        {
            _ = LsaClose(policy);
        }

        static void CheckStatus(int status)
        {
            if (status != 0)
            {
                throw new Win32Exception(LsaNtStatusToWinError(status));
            }
        }
    }

    /// <summary>Stops a service, if it exists and runs.</summary>
    public static void Stop(string name)
    {
        if (Find(name) is null)
        {
            return;
        }

        using var controller = new ServiceController(name);
        if (controller.Status != ServiceControllerStatus.Stopped)
        {
            if (controller.Status != ServiceControllerStatus.StopPending)
            {
                controller.Stop(stopDependentServices: false);
            }

            controller.WaitForStatus(ServiceControllerStatus.Stopped, Longest);
        }
    }

    /// <summary>Starts a service, and checks that its program stays running.</summary>
    public static async Task StartAsync(string name, CancellationToken cancellationToken)
    {
        using var controller = new ServiceController(name);
        controller.Start();
        controller.WaitForStatus(ServiceControllerStatus.Running, Longest);

        // Windows calls it running before the program has opened its ports.
        await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
        controller.Refresh();
        if (controller.Status != ServiceControllerStatus.Running)
        {
            throw new InvalidOperationException(Texts.Get("Error.Stopped", name));
        }
    }

    private static void WithService(string name, Action<nint> use)
    {
        var manager = OpenSCManager(null, null, ConnectAndCreate);
        Check(manager != 0);
        try
        {
            var service = OpenService(manager, name, AllAccess);
            Check(service != 0);
            Use(service, use);
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    /// <summary>Uses a service, then closes it.</summary>
    private static void Use(nint service, Action<nint> use)
    {
        try
        {
            use(service);
        }
        finally
        {
            CloseServiceHandle(service);
        }
    }

    /// <summary>Turns a failure of the last call into an exception, with the message of Windows.</summary>
    private static void Check(bool success)
    {
        if (!success)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenSCManagerW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint OpenSCManager(string? machine, string? database, int rights);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenServiceW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint OpenService(nint manager, string name, int rights);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateServiceW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CreateService(
        nint manager, string name, string displayName, int rights, int type, int start, int error, string command,
        string? group, nint tag, string? dependencies, string account, string? password);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "ChangeServiceConfigW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig(
        nint service, int type, int start, int error, string command, string? group, nint tag, string? dependencies,
        string account, string? password, string? displayName);

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2(nint service, int level, ref ServiceDescription description);

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2(nint service, int level, ref Recovery recovery);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceObjectSecurity(nint service, int part, byte[]? descriptor, int size, out int needed);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceObjectSecurity(nint service, int part, byte[] descriptor);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint handle);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int LsaOpenPolicy(nint system, ref LsaAttributes attributes, int rights, out nint policy);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int LsaAddAccountRights(nint policy, byte[] account, [In] LsaString[] rights, int count);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int LsaClose(nint policy);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int LsaNtStatusToWinError(int status);

    /// <summary>SERVICE_DESCRIPTION of the Windows API.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceDescription
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Text;
    }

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

    /// <summary>LSA_OBJECT_ATTRIBUTES of the Windows API, which is always empty.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct LsaAttributes
    {
        public int Length;
        public nint RootDirectory;
        public nint ObjectName;
        public int Attributes;
        public nint SecurityDescriptor;
        public nint SecurityQualityOfService;
    }

    /// <summary>LSA_UNICODE_STRING of the Windows API. Its lengths are in bytes.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LsaString
    {
        public ushort Length;
        public ushort MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Text;
    }
}

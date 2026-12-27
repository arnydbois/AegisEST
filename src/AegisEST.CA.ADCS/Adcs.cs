//===============================================================================================================
// Name        : Adcs.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Functions shared by the AD CS adapters.
// Description : Creates and releases the COM components of Windows, runs their calls on separate threads, and
//               describes their errors.
//===============================================================================================================

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AegisEST.CA.ADCS;

/// <summary>What the adapters share.</summary>
internal static class Adcs
{
    /// <exception cref="InvalidDataException">The address is not complete.</exception>
    public static string CheckConfig(string config) =>
        config?.Split('\\') is [{ Length: > 0 }, { Length: > 0 }]
            ? config
            : throw new InvalidDataException("The AD CS authority must be written as server\\name.");

    /// <summary>Creates a component of Windows from its class identifier.</summary>
    [SupportedOSPlatform("windows")]
    public static T Create<T>(string type) => (T)Activator.CreateInstance(Type.GetTypeFromCLSID(new(type))!)!;

    /// <summary>Gives the number of an error and the text of Windows, in the language of the server.</summary>
    public static string Describe(int error) =>
        // The pointer -1 means: ignore the error details left on this thread by an earlier call.
        $"0x{error:X8} {Marshal.GetExceptionForHR(error, new IntPtr(-1))?.Message}";

    /// <summary>Uses a component on its own thread, because a call can block for a long time.</summary>
    public static Task<TResult> CallAsync<T, TResult>(Func<T> create, Func<T, TResult> call)
        where T : class => Task.Factory.StartNew(
            () => Use(create(), call),
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);

    /// <summary>Uses a component, then releases it at once, without waiting for the garbage collector.</summary>
    public static TResult Use<T, TResult>(T com, Func<T, TResult> call)
        where T : class
    {
        try
        {
            return call(com);
        }
        finally
        {
            if (OperatingSystem.IsWindows() && Marshal.IsComObject(com))
            {
                Marshal.FinalReleaseComObject(com);
            }
        }
    }
}

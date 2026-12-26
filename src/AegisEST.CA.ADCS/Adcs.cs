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

    [SupportedOSPlatform("windows")]
    public static T Create<T>(string type) => (T)Activator.CreateInstance(Type.GetTypeFromCLSID(new(type))!)!;

    public static string Describe(int error) =>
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

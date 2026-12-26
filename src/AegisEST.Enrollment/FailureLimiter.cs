using System.Net;

namespace AegisEST.Enrollment;

/// <summary>
/// Counts failed attempts in memory. It slows a source down, but never locks a device or cancels a code.
/// </summary>
internal sealed class FailureLimiter(TimeProvider clock, EnrollmentSettings settings)
{
    private const int CleanupThreshold = 1000;

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Address, string? Device), Queue<DateTimeOffset>> _failures = [];

    public bool IsLimited(IPAddress source, string device)
    {
        var address = Normalize(source);
        lock (_lock)
        {
            return Count((address, null)) >= settings.FailuresPerSource
                || Count((address, Normalize(device))) >= settings.FailuresPerDevice;
        }
    }

    public void Add(IPAddress source, string device)
    {
        var address = Normalize(source);
        lock (_lock)
        {
            if (_failures.Count >= CleanupThreshold)
            {
                foreach (var key in _failures.Keys.ToList())
                {
                    Count(key);
                }
            }

            Record((address, null));
            Record((address, Normalize(device)));
        }
    }

    // The same client may be seen as an IPv4 address or as the same address mapped to IPv6.
    internal static string Normalize(IPAddress source) =>
        (source.IsIPv4MappedToIPv6 ? source.MapToIPv4() : source).ToString();

    private static string Normalize(string device) => device.ToUpperInvariant();

    private void Record((string, string?) key)
    {
        if (!_failures.TryGetValue(key, out var dates))
        {
            _failures[key] = dates = new();
        }

        dates.Enqueue(clock.GetUtcNow());
    }

    private int Count((string, string?) key)
    {
        if (!_failures.TryGetValue(key, out var dates))
        {
            return 0;
        }

        var limit = clock.GetUtcNow() - settings.FailureWindow;
        while (dates.TryPeek(out var date) && date <= limit)
        {
            dates.Dequeue();
        }

        if (dates.Count == 0)
        {
            _failures.Remove(key);
        }

        return dates.Count;
    }
}

//===============================================================================================================
// Name        : FailureLimiter.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Limits the failed authentications.
// Description : Counts in memory the failures of each source, for one device and for all of them. It slows down
//               the search for a code without letting anyone block a device.
//===============================================================================================================

using System.Net;

namespace AegisEST.Enrollment;

/// <summary>
/// Counts failed attempts in memory. It slows a source down, but never locks a device or cancels a code.
/// </summary>
internal sealed class FailureLimiter(TimeProvider clock, EnrollmentSettings settings)
{
    /// <summary>Number of entries from which the old ones are removed, so that the memory stays limited.</summary>
    private const int CleanupThreshold = 1000;

    private readonly Lock _lock = new();

    // For each source, and for each source and device name: the dates of the recent failures.
    private readonly Dictionary<(string Address, string? Device), Queue<DateTimeOffset>> _failures = [];

    // Doubles with what remains, so that many sources at once do not make each call read the whole table.
    private int _cleanupAt = CleanupThreshold;

    /// <summary>Tells whether a source failed too often, for this device or for all of them.</summary>
    public bool IsLimited(IPAddress source, string device)
    {
        var address = Normalize(source);
        lock (_lock)
        {
            return Count((address, null)) >= settings.FailuresPerSource
                || Count((address, Normalize(device))) >= settings.FailuresPerDevice;
        }
    }

    /// <summary>Records a failure.</summary>
    public void Add(IPAddress source, string device)
    {
        var address = Normalize(source);
        lock (_lock)
        {
            if (_failures.Count >= _cleanupAt)
            {
                foreach (var key in _failures.Keys.ToList())
                {
                    Count(key);
                }

                _cleanupAt = Math.Max(CleanupThreshold, 2 * _failures.Count);
            }

            Record((address, null));
            Record((address, Normalize(device)));
        }
    }

    // The same client may be seen as an IPv4 address or as the same address mapped to IPv6.
    internal static string Normalize(IPAddress source) =>
        (source.IsIPv4MappedToIPv6 ? source.MapToIPv4() : source).ToString();

    /// <summary>The case of a device name does not matter, so it must not give more attempts.</summary>
    private static string Normalize(string device) => device.ToUpperInvariant();

    /// <summary>Adds the current date to an entry.</summary>
    private void Record((string, string?) key)
    {
        if (!_failures.TryGetValue(key, out var dates))
        {
            _failures[key] = dates = new();
        }

        dates.Enqueue(clock.GetUtcNow());
    }

    /// <summary>Counts the failures that are still recent, and forgets the others.</summary>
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

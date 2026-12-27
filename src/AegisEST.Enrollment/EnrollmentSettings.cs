//===============================================================================================================
// Name        : EnrollmentSettings.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Durations and limits of the decisions.
// Description : Validity of the codes, waiting times given to the devices, attempts and certificates allowed.
//===============================================================================================================

namespace AegisEST.Enrollment;

/// <summary>Durations and limits. The default values are those of the documentation.</summary>
public sealed record EnrollmentSettings
{
    /// <summary>Validity of an enrollment code.</summary>
    public TimeSpan CodeValidity { get; init; } = TimeSpan.FromHours(24);

    /// <summary>Time during which a repeated request receives the same certificate again.</summary>
    public TimeSpan RepeatWindow { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Delay announced while the authority holds a request.</summary>
    public TimeSpan PendingRetry { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Delay announced while the same request is being processed, or while a service is unavailable.</summary>
    public TimeSpan BusyRetry { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Delay announced while the issuance is stopped.</summary>
    public TimeSpan StoppedRetry { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Certificates that a device may obtain for a profile in 24 hours.</summary>
    public int CertificatesPerDay { get; init; } = 5;

    /// <summary>Failures accepted for a device name and a source address during the failure window.</summary>
    public int FailuresPerDevice { get; init; } = 20;

    /// <summary>Failures accepted for a source address during the failure window.</summary>
    public int FailuresPerSource { get; init; } = 100;

    /// <summary>Period over which failures are counted.</summary>
    public TimeSpan FailureWindow { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>How long before its issuance a certificate should start to be valid.</summary>
    public TimeSpan ValidityMargin { get; init; } = TimeSpan.FromMinutes(5);
}

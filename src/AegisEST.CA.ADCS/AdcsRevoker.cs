using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace AegisEST.CA.ADCS;

/// <summary>Revokes certificates in AD CS, under the Windows account of the program.</summary>
public sealed class AdcsRevoker : ICertificateRevoker
{
    private const string AdminClass = "37EABAF0-7FB6-11D0-8817-00A0C903B83C";

    // Not "on hold" (6), which could be cancelled.
    private const int Unspecified = 0;
    private const double Immediately = 0;

    private readonly string _config;
    private readonly Func<ICertAdmin> _connect;

    /// <summary>Prepares the adapter. The authority is not contacted.</summary>
    /// <param name="config">Authority, as <c>server\name of the authority</c>.</param>
    [SupportedOSPlatform("windows")]
    public AdcsRevoker(string config)
        : this(config, () => Adcs.Create<ICertAdmin>(AdminClass))
    {
    }

    internal AdcsRevoker(string config, Func<ICertAdmin> connect) =>
        (_config, _connect) = (Adcs.CheckConfig(config), connect);

    /// <inheritdoc/>
    public Task<string?> RevokeAsync(byte[] certificate, CancellationToken cancellationToken)
    {
        // Always an even number of digits, as AD CS requires.
        using var parsed = X509CertificateLoader.LoadCertificate(certificate);
        var serial = parsed.SerialNumber;
        return Adcs.CallAsync(_connect, com =>
        {
            var error = com.RevokeCertificate(_config, serial, Unspecified, Immediately);
            return error < 0 ? Adcs.Describe(error) : null;
        });
    }
}

using System.Runtime.Versioning;

namespace AegisEST.CA.ADCS;

/// <summary>
/// Publishes the CRL of an AD CS authority, under the Windows account of the program. This account needs the right
/// "Manage CA", which is why only the publisher uses this class.
/// </summary>
/// <param name="config">Authority, as <c>server\name of the authority</c>. It is not contacted yet.</param>
[SupportedOSPlatform("windows")]
public sealed class AdcsCrlPublisher(string config) : ICrlPublisher
{
    private const string AdminClass = "37EABAF0-7FB6-11D0-8817-00A0C903B83C";

    private const int Base64 = 1;
    private const int BaseCrl = 1;
    private const int DefaultPeriod = 0;

    // Disposition in the database.
    private const int Revoked = 21;

    private readonly string _config = Adcs.CheckConfig(config);

    /// <inheritdoc/>
    public Task<byte[]> ReadCrlAsync(CancellationToken cancellationToken) =>
        CallAsync(admin => Convert.FromBase64String((string)admin.GetCRL(_config, Base64)));

    /// <inheritdoc/>
    public Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        AdcsView.ReadAsync(
            _config,
            ["SerialNumber"],
            row => (string)row[0]!,
            ("Request.Disposition", AdcsView.Equal, Revoked),
            ("Request.RevokedWhen", AdcsView.GreaterOrEqual, AdcsView.Before(since)),
            ("NotAfter", AdcsView.GreaterOrEqual, AdcsView.Before(DateTimeOffset.UtcNow)));

    /// <inheritdoc/>
    public Task PublishAsync(CancellationToken cancellationToken) => CallAsync(admin =>
    {
        // Asking for a delta CRL is an error where they are not in use.
        admin.PublishCRLs(_config, (double)DefaultPeriod, BaseCrl);
        return true;
    });

    // Late binding: this component has many methods, and only a few are used here.
    private static Task<T> CallAsync<T>(Func<dynamic, T> call) =>
        Adcs.CallAsync(() => Adcs.Create<object>(AdminClass), call);
}

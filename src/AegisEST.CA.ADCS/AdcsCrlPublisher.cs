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
    private const string ViewClass = "A12D0F7A-1E84-11D1-9BD6-00C04FB683FA";

    private const int Base64 = 1;
    private const int BaseCrl = 1;
    private const int DefaultPeriod = 0;

    // Viewing the database.
    private const int Schema = 0;
    private const int Equal = 0x1;
    private const int GreaterOrEqual = 0x8;
    private const int Unsorted = 0;
    private const int End = -1;
    private const int Revoked = 21;

    // AD CS does not say in which time zone it reads dates.
    private static readonly TimeSpan Margin = TimeSpan.FromDays(1);

    private readonly string _config = Adcs.CheckConfig(config);

    /// <inheritdoc/>
    public Task<byte[]> ReadCrlAsync(CancellationToken cancellationToken) =>
        CallAsync(AdminClass, admin => Convert.FromBase64String((string)admin.GetCRL(_config, Base64)));

    /// <inheritdoc/>
    public Task<IReadOnlyList<string>> ListRevokedAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        CallAsync<IReadOnlyList<string>>(ViewClass, view =>
        {
            view.OpenConnection(_config);
            Restrict(view, "Request.Disposition", Equal, Revoked);
            Restrict(view, "Request.RevokedWhen", GreaterOrEqual, (since - Margin).UtcDateTime);
            Restrict(view, "NotAfter", GreaterOrEqual, (DateTimeOffset.UtcNow - Margin).UtcDateTime);
            view.SetResultColumnCount(1);
            view.SetResultColumn(view.GetColumnIndex(Schema, "SerialNumber"));

            var serials = new List<string>();
            var rows = view.OpenView();
            while (rows.Next() != End)
            {
                var columns = rows.EnumCertViewColumn();
                columns.Next();
                serials.Add((string)columns.GetValue(0));
            }

            return serials;
        });

    /// <inheritdoc/>
    public Task PublishAsync(CancellationToken cancellationToken) => CallAsync(AdminClass, admin =>
    {
        // Asking for a delta CRL is an error where they are not in use.
        admin.PublishCRLs(_config, (double)DefaultPeriod, BaseCrl);
        return true;
    });

    private static void Restrict(dynamic view, string column, int comparison, object value) =>
        view.SetRestriction(view.GetColumnIndex(Schema, column), comparison, Unsorted, value);

    // Late binding: these components have many methods, and only a few are used here.
    private static Task<T> CallAsync<T>(string type, Func<dynamic, T> call) =>
        Adcs.CallAsync(() => Adcs.Create<object>(type), call);
}

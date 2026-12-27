//===============================================================================================================
// Name        : AdcsReader.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Reads the requests and certificates recorded by AD CS.
// Description : Converts the rows of the database of AD CS into records that do not depend on it, and finds the
//               enrollment identifier that AdcsIssuer wrote.
//===============================================================================================================

using System.Globalization;
using System.Runtime.Versioning;

namespace AegisEST.CA.ADCS;

/// <summary>
/// Reads the records of an AD CS authority, under the Windows account of the program. The right "Issue and Manage
/// Certificates", which the control program has already, is enough.
/// </summary>
/// <param name="config">Authority, as <c>server\name of the authority</c>. It is not contacted yet.</param>
[SupportedOSPlatform("windows")]
public sealed class AdcsReader(string config) : IAuthorityReader
{
    /// <summary>Columns to read, in the order that <see cref="Read"/> expects.</summary>
    private static readonly string[] Columns =
    [
        "Request.RequestID", "Request.Disposition", "Request.RequesterName", "Request.RequestAttributes",
        "CertificateTemplate", "SerialNumber", "CommonName", "NotAfter",
    ];

    private readonly string _config = Adcs.CheckConfig(config);

    /// <inheritdoc/>
    public Task<IReadOnlyList<AuthorityRecord>> ListRequestsAsync(
        DateTimeOffset since, CancellationToken cancellationToken) =>
        ListAsync(("Request.SubmittedWhen", AdcsView.GreaterOrEqual, AdcsView.Before(since)));

    /// <inheritdoc/>
    public async Task<IReadOnlyList<AuthorityRecord>> ListCertificatesAsync(
        DateTimeOffset? since, CancellationToken cancellationToken)
    {
        // An expired certificate is of no interest: nobody accepts it any more.
        var valid = ("NotAfter", AdcsView.GreaterOrEqual, (object)AdcsView.Before(DateTimeOffset.UtcNow));
        var records = await (since is { } date
            ? ListAsync(valid, ("Request.ResolvedWhen", AdcsView.GreaterOrEqual, AdcsView.Before(date)))
            : ListAsync(valid)).ConfigureAwait(false);

        // AD CS gives an end date to the pending and refused requests too, but no serial number.
        return
        [
            .. records.Where(r => r is
            {
                State: AuthorityRecordState.Issued or AuthorityRecordState.Revoked, SerialNumber: not null,
            }),
        ];
    }

    /// <inheritdoc/>
    public async Task<AuthorityOutcome> ReadAsync(AuthorityRequestId id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(id);

        // The number of a request is unique, so there is one row at most.
        var rows = await AdcsView.ReadAsync(
            _config,
            ["Request.Disposition", "RawCertificate", "Request.DispositionMessage"],
            row => row,
            ("Request.RequestID", AdcsView.Equal, int.Parse(id.Value, NumberStyles.None, CultureInfo.InvariantCulture)))
            .ConfigureAwait(false);
        return rows is not [var found] ? throw new InvalidOperationException($"The request {id.Value} does not exist.")
            : ReadState(found[0]) switch
            {
                AuthorityRecordState.Issued =>
                    new AuthorityOutcome.Issued(Convert.FromBase64String((string)found[1]!), id),
                AuthorityRecordState.Pending => new AuthorityOutcome.Pending(id),
                AuthorityRecordState.Revoked =>
                    new AuthorityOutcome.Denied($"Request {id.Value}: the certificate was revoked"),
                _ => new AuthorityOutcome.Denied($"Request {id.Value}: {(found[2] as string)?.Trim()}"),
            };
    }

    /// <summary>Finds the enrollment identifier in the attributes, which are lines of text.</summary>
    internal static Guid? ReadCorrelation(string? attributes)
    {
        foreach (var line in (attributes ?? "").Split('\n'))
        {
            if (line.Split(':', 2) is [var name, var value]
                && name.Trim().Equals(AdcsIssuer.CorrelationAttribute, StringComparison.OrdinalIgnoreCase)
                && Guid.TryParse(value.Trim(), out var id))
            {
                return id;
            }
        }

        return null;
    }

    /// <summary>Reads a disposition, or gives <see langword="null"/> for the certificates of the authority itself.</summary>
    internal static AuthorityRecordState? ReadState(object? disposition) =>
        Convert.ToInt32(disposition, CultureInfo.InvariantCulture) switch
        {
            // States in the database of AD CS: 8 active, 9 pending, 20 issued, 21 revoked, 30 error, 31 denied.
            8 or 9 => AuthorityRecordState.Pending,
            20 => AuthorityRecordState.Issued,
            21 => AuthorityRecordState.Revoked,
            30 or 31 => AuthorityRecordState.Refused,
            _ => null,
        };

    /// <summary>Reads the rows that meet the restrictions, without those of the authority itself.</summary>
    private async Task<IReadOnlyList<AuthorityRecord>> ListAsync(
        params (string Column, int Comparison, object Value)[] restrictions)
    {
        var rows = await AdcsView.ReadAsync(_config, Columns, Read, restrictions).ConfigureAwait(false);
        return [.. rows.OfType<AuthorityRecord>()];
    }

    /// <summary>Converts a row. AD CS keeps its dates in UTC, without saying so.</summary>
    private static AuthorityRecord? Read(object?[] row) => ReadState(row[1]) is not { } state
        ? null
        : new(new(Convert.ToString(row[0], CultureInfo.InvariantCulture)!), state, row[2] as string ?? "")
        {
            CorrelationId = ReadCorrelation(row[3] as string),
            Template = row[4] as string,
            SerialNumber = row[5] as string,
            CommonName = row[6] as string,
            NotAfter = row[7] is DateTime end ? new DateTimeOffset(DateTime.SpecifyKind(end, DateTimeKind.Utc)) : null,
        };
}

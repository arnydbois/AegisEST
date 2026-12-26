using System.Runtime.Versioning;

namespace AegisEST.CA.ADCS;

/// <summary>Reads rows in the database of an AD CS authority.</summary>
[SupportedOSPlatform("windows")]
internal static class AdcsView
{
    public const int Equal = 0x1;
    public const int GreaterOrEqual = 0x8;

    private const string ViewClass = "A12D0F7A-1E84-11D1-9BD6-00C04FB683FA";
    private const int Schema = 0;
    private const int Unsorted = 0;
    private const int End = -1;
    private const int Base64 = 1;

    // AD CS does not say in which time zone it reads dates.
    private static readonly TimeSpan Margin = TimeSpan.FromDays(1);

    /// <summary>Gives a limit that is certainly before a date.</summary>
    public static DateTime Before(DateTimeOffset date) => (date - Margin).UtcDateTime;

    /// <summary>Reads some columns of every row that meets all the restrictions.</summary>
    public static Task<IReadOnlyList<T>> ReadAsync<T>(
        string config, IReadOnlyList<string> columns, Func<object?[], T> convert,
        params (string Column, int Comparison, object Value)[] restrictions) =>
        CallAsync<IReadOnlyList<T>>(view =>
        {
            view.OpenConnection(config);
            foreach (var (column, comparison, value) in restrictions)
            {
                view.SetRestriction(view.GetColumnIndex(Schema, column), comparison, Unsorted, value);
            }

            view.SetResultColumnCount(columns.Count);
            foreach (var column in columns)
            {
                view.SetResultColumn(view.GetColumnIndex(Schema, column));
            }

            var found = new List<T>();
            var rows = view.OpenView();
            while (rows.Next() != End)
            {
                var values = new object?[columns.Count];
                var cells = rows.EnumCertViewColumn();
                for (var i = 0; i < values.Length; i++)
                {
                    cells.Next();
                    values[i] = cells.GetValue(Base64);
                }

                found.Add(convert(values));
            }

            return found;
        });

    // Late binding: this component has many methods, and only a few are used here.
    private static Task<T> CallAsync<T>(Func<dynamic, T> call) =>
        Adcs.CallAsync(() => Adcs.Create<object>(ViewClass), call);
}

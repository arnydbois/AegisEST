//===============================================================================================================
// Name        : AdcsView.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Asks questions to the database of AD CS.
// Description : Reads chosen columns of the rows that meet some restrictions. Each component is released as soon
//               as possible, because the authority accepts few sessions.
//===============================================================================================================

using System.Runtime.Versioning;

namespace AegisEST.CA.ADCS;

/// <summary>Reads rows in the database of an AD CS authority.</summary>
[SupportedOSPlatform("windows")]
internal static class AdcsView
{
    // Comparisons of certview.h.
    public const int Equal = 0x1;
    public const int GreaterOrEqual = 0x8;

    /// <summary>Class of the component that reads the database (CertView).</summary>
    private const string ViewClass = "A12D0F7A-1E84-11D1-9BD6-00C04FB683FA";

    // Other values of certview.h. "End" is what Next returns after the last row.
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
            // The authority filters the rows: only the useful ones cross the network.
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

            // The authority accepts a limited number of sessions, and one stays open as long as these rows exist.
            object rows = view.OpenView();
            return Adcs.Use(rows, r => ReadRows(r, columns.Count, convert));
        });

    /// <summary>Reads every row, and releases the cells of each one at once.</summary>
    private static List<T> ReadRows<T>(dynamic rows, int width, Func<object?[], T> convert)
    {
        var found = new List<T>();
        while (rows.Next() != End)
        {
            object cells = rows.EnumCertViewColumn();
            found.Add(convert(Adcs.Use(cells, c => ReadCells(c, width))));
        }

        return found;
    }

    /// <summary>Reads the cells of a row, in the order of the requested columns.</summary>
    private static object?[] ReadCells(dynamic cells, int width)
    {
        var values = new object?[width];
        for (var i = 0; i < values.Length; i++)
        {
            cells.Next();
            values[i] = cells.GetValue(Base64);
        }

        return values;
    }

    // Late binding: this component has many methods, and only a few are used here.
    // DANGER: a mistyped method name is only seen when it runs. The tests on a real authority cover each call.
    private static Task<T> CallAsync<T>(Func<dynamic, T> call) =>
        Adcs.CallAsync(() => Adcs.Create<object>(ViewClass), call);
}

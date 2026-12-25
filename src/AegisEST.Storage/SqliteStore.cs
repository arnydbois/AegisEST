using AegisEST.Enrollment;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AegisEST.Storage;

/// <summary>Database of the control process, in one SQLite file. Only one process may use it.</summary>
public sealed class SqliteStore : IEnrollmentStore, IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly DbContextOptions<StorageContext> _options;
    private readonly SemaphoreSlim _turn = new(1);
    private bool _closed;

    private SqliteStore(SqliteConnection connection)
    {
        _connection = connection;
        _options = new DbContextOptionsBuilder<StorageContext>().UseSqlite(connection).Options;
    }

    /// <summary>Opens a database, or creates it, and applies the migrations it lacks after a backup.</summary>
    /// <exception cref="InvalidOperationException">The database was used by a newer version.</exception>
    public static SqliteStore Open(string path, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        var connection = Connect(path);
        try
        {
            // Every committed transaction must survive a power failure: losing one could lift a ban.
            Execute(connection, "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;");
            var store = new SqliteStore(connection);
            store.Migrate(path, clock);
            return store;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    public Task<T> TransactAsync<T>(Func<IEnrollmentSession, T> work, CancellationToken cancellationToken) =>
        ChangeAsync(work, cancellationToken);

    /// <summary>Runs a piece of work that may also change the inventory, in one transaction.</summary>
    public async Task<T> ChangeAsync<T>(Func<StorageSession, T> work, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(work);
        await _turn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            using var context = new StorageContext(_options);
            using var transaction = context.Database.BeginTransaction();
            var result = work(new StorageSession(context));
            transaction.Commit();
            return result;
        }
        finally
        {
            _turn.Release();
        }
    }

    /// <summary>Copies the database while the service is running.</summary>
    /// <exception cref="IOException">The target exists.</exception>
    public async Task BackupAsync(string target, CancellationToken cancellationToken)
    {
        await _turn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            Backup(target);
        }
        finally
        {
            _turn.Release();
        }
    }

    /// <summary>Closes the database, after the transaction in progress.</summary>
    public void Dispose()
    {
        // The semaphore is not disposed: work that is still waiting for its turn must learn that the store is closed.
        _turn.Wait();
        try
        {
            _closed = true;
            _connection.Dispose();
        }
        finally
        {
            _turn.Release();
        }
    }

    private static SqliteConnection Connect(string path)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            ForeignKeys = true,

            // A pooled connection would keep the file open after Dispose.
            Pooling = false,
        }.ConnectionString);
        connection.Open();
        return connection;
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private void Backup(string target)
    {
        // Creating the file first guarantees that nothing is overwritten.
        new FileStream(target, FileMode.CreateNew).Dispose();
        using var copy = Connect(target);
        _connection.BackupDatabase(copy);
    }

    private void Migrate(string path, TimeProvider clock)
    {
        using var context = new StorageContext(_options);
        var known = context.Database.GetMigrations().ToList();
        var applied = context.Database.GetAppliedMigrations().ToList();
        if (applied.Except(known).Any())
        {
            throw new InvalidOperationException("This database was used by a newer version of AegisEST.");
        }

        if (applied.Count == known.Count)
        {
            return;
        }

        if (applied.Count > 0)
        {
            Backup($"{path}.{clock.GetUtcNow():yyyyMMddHHmmss}.bak");
        }

        context.Database.Migrate();
    }
}

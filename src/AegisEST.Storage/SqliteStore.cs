//===============================================================================================================
// Name        : SqliteStore.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Opens the SQLite database and runs the transactions.
// Description : One transaction at a time, written to the disk before it is confirmed. Applies the migrations
//               after a backup, and copies the database while the program runs.
//===============================================================================================================

using AegisEST.Audit;
using AegisEST.Enrollment;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AegisEST.Storage;

/// <summary>Database of the control process, in one SQLite file. Only one process may use it.</summary>
public sealed class SqliteStore : IEnrollmentStore, IDisposable
{
    private readonly SqliteConnection _connection;
    // Value of user_version in a copy that was never opened.
    private const int BackupMark = 1;

    private readonly DbContextOptions<StorageContext> _options;

    // One transaction at a time: a decision never sees half of another one.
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

        // SQLite would only say that it is unable to open the file.
        if (Path.GetDirectoryName(Path.GetFullPath(path)) is { } folder && !Directory.Exists(folder))
        {
            throw new DirectoryNotFoundException($"The folder of the database, {folder}, does not exist.");
        }

        var connection = Connect(path);
        try
        {
            // Every committed transaction must survive a power failure: losing one could lift a ban.
            Execute(connection, "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;");
            var store = new SqliteStore(connection);
            store.Migrate(path, clock);
            store.DetectRestore(clock);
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

            // If the work throws, the transaction is not committed: nothing of what it wrote remains.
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

    /// <summary>
    /// Copies the database while the service is running, to send the copy elsewhere. The temporary file is next to the
    /// database, where the same accounts can read it, and disappears when the stream is closed.
    /// </summary>
    public async Task<Stream> OpenBackupAsync(CancellationToken cancellationToken)
    {
        var target = $"{_connection.DataSource}.{Guid.NewGuid():N}.download";
        try
        {
            await BackupAsync(target, cancellationToken).ConfigureAwait(false);
            return new FileStream(
                target, FileMode.Open, FileAccess.Read, FileShare.None, bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        }
        catch
        {
            File.Delete(target);
            throw;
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

    /// <summary>Opens the file. SQLite only checks the links between tables if it is asked to.</summary>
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

    /// <summary>Runs a command that has no result.</summary>
    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    /// <summary>Copies the database into a new file, and marks it as a backup.</summary>
    private void Backup(string target)
    {
        // Creating the file first guarantees that nothing is overwritten.
        new FileStream(target, FileMode.CreateNew).Dispose();
        using var copy = Connect(target);
        _connection.BackupDatabase(copy);

        // SQLite keeps this number for the application. The mark is outside the tables, so the copy stays exact.
        Execute(copy, $"PRAGMA user_version = {BackupMark};");
    }

    /// <summary>
    /// Stops the issuance if this file is a backup: the bans made since could be missing. The mark is then removed, so
    /// that the next start does not stop it again.
    /// </summary>
    private void DetectRestore(TimeProvider clock)
    {
        using var context = new StorageContext(_options);
        using var transaction = context.Database.BeginTransaction();
        if (context.Database.SqlQueryRaw<int>("SELECT user_version AS Value FROM pragma_user_version").Single()
            != BackupMark)
        {
            return;
        }

        new StorageSession(context).DeclareRestored(new(AuditAuthorKind.Service), clock.GetUtcNow());
        context.Database.ExecuteSqlRaw("PRAGMA user_version = 0;");
        transaction.Commit();
    }

    /// <summary>Brings the tables to the version of this program.</summary>
    private void Migrate(string path, TimeProvider clock)
    {
        using var context = new StorageContext(_options);
        var known = context.Database.GetMigrations().ToList();
        var applied = context.Database.GetAppliedMigrations().ToList();

        // An older program could ignore a rule that a newer one wrote, so it refuses to start.
        if (applied.Except(known).Any())
        {
            throw new InvalidOperationException("This database was used by a newer version of AegisEST.");
        }

        if (applied.Count == known.Count)
        {
            return;
        }

        // A new database has nothing to save.
        if (applied.Count > 0)
        {
            Backup($"{path}.{clock.GetUtcNow():yyyyMMddHHmmss}.bak");
        }

        context.Database.Migrate();
    }
}

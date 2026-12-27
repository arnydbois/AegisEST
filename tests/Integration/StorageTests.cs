//===============================================================================================================
// Name        : StorageTests.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tests of the database.
// Description : Transactions, restarts, backups, migrations, and rules that the database checks by itself.
// Usage       : dotnet run --project tests/Integration -- -class AegisEST.Tests.Integration.StorageTests
//===============================================================================================================

using System.Security.Cryptography;
using AegisEST.Audit;
using AegisEST.Enrollment;
using AegisEST.Inventory;
using AegisEST.Lifecycle;
using AegisEST.Security;
using AegisEST.Storage;
using AegisEST.Tests.Unit;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AegisEST.Tests.Integration;

/// <summary>Real database: transactions, rules checked by the database itself, backups and migrations.</summary>
public sealed class StorageTests : IDisposable
{
    private readonly World _world = new();
    private readonly ECDsa _key = World.NewKey();

    private SqliteTestStore Database => (SqliteTestStore)_world.Store;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _world.Dispose();
        _key.Dispose();
    }

    [Fact]
    public async Task Closing_waits_for_the_transaction_in_progress()
    {
        var path = Path.Combine(Path.GetTempPath(), $"aegisest-{Guid.NewGuid()}.db");
        var store = SqliteStore.Open(path, TimeProvider.System);
        try
        {
            using var started = new ManualResetEventSlim();
            using var finish = new ManualResetEventSlim();
            var work = Task.Run(
                () => store.ChangeAsync(
                    _ =>
                    {
                        started.Set();
                        finish.Wait(TestContext.Current.CancellationToken);
                        return true;
                    },
                    TestContext.Current.CancellationToken),
                TestContext.Current.CancellationToken);
            started.Wait(TestContext.Current.CancellationToken);
            var closing = Task.Run(store.Dispose, TestContext.Current.CancellationToken);
            await Task.WhenAny(closing, Task.Delay(300, TestContext.Current.CancellationToken));
            Assert.False(closing.IsCompleted);
            finish.Set();
            Assert.True(await work);
            await closing;
            await Assert.ThrowsAsync<ObjectDisposedException>(
                () => store.ChangeAsync(_ => true, TestContext.Current.CancellationToken));
        }
        finally
        {
            store.Dispose();
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Everything_is_still_there_after_a_restart()
    {
        var certificate = await _world.Enroll(_key);
        Database.Store.Dispose();
        using var reopened = SqliteStore.Open(Database.File, _world.Clock);
        var found = await reopened.TransactAsync(
            s => s.FindCertificate(Convert.ToHexString(SHA256.HashData(certificate))), Cancellation);
        Assert.Equal(certificate, found!.Der);
        Assert.Equal(CertificateState.Active, found.State);
    }

    [Fact]
    public void Profile_is_read_back_without_losing_a_rule()
    {
        var profile = new CertificateProfile("strict", "Template")
        {
            RequestPolicy = new() { Curves = ["1.2.3"], SignatureAlgorithms = ["1.2.4"], ExtendedKeyUsages = [] },
            Authorities = [[1, 2], [3]],
            ExtendedKeyUsages = [Oids.ClientAuthentication],
            MaximumValidity = TimeSpan.FromDays(10),
            KeyReuse = KeyReuse.AllowedUntilAge,
            MaximumKeyAge = TimeSpan.FromDays(20),
            ChannelBindingRequired = true,
        };
        Database.Run(s =>
        {
            s.Save(profile);
            return 0;
        });
        Assert.Equivalent(profile, Database.Run(s => s.FindProfile("strict")), strict: true);
    }

    [Fact]
    public void Profile_with_a_rule_unknown_to_this_version_is_not_used()
    {
        Database.Run(s => s.Context.Database.ExecuteSqlRaw(
            "UPDATE Profiles SET Definition = json_set(Definition, '$.NewRule', 1)"));
        Assert.Throws<System.Text.Json.JsonException>(() => Database.Run(s => s.FindProfile(World.Profile)));
    }

    [Fact]
    public async Task Failed_transaction_changes_nothing()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => Database.Store.TransactAsync<int>(
            s =>
            {
                s.Save(_world.Device with { State = DeviceState.Banned });
                throw new InvalidOperationException();
            },
            Cancellation));
        Assert.Equal(DeviceState.Authorized, Database.Run(s => s.FindDevice(_world.Device.Id))!.State);
    }

    [Fact]
    public async Task Transactions_run_one_at_a_time()
    {
        Database.Run(s =>
        {
            s.Save(new Device(_world.Device.Id, "0"));
            return 0;
        });
        await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(
            () => Database.Store.TransactAsync(
                s =>
                {
                    var device = s.FindDevice(_world.Device.Id)!;
                    s.Save(device with { Name = $"{int.Parse(device.Name, null) + 1}" });
                    return 0;
                },
                Cancellation),
            Cancellation)));
        Assert.Equal("50", Database.Run(s => s.FindDevice(_world.Device.Id))!.Name);
    }

    [Fact]
    public async Task Two_requests_at_the_same_time_cannot_share_a_code()
    {
        var code = await _world.Open();
        var requests = Enumerable.Range(0, 8).Select(_ =>
        {
            using var key = World.NewKey();
            return World.Request(key);
        }).ToList();
        var decisions = await Task.WhenAll(
            requests.Select(r => Task.Run(() => _world.BeginEnroll(code, r), Cancellation)));
        Assert.Single(decisions.OfType<EnrollmentDecision.Approved>());
    }

    [Fact]
    public async Task Database_itself_refuses_to_restore_a_revoked_certificate()
    {
        var certificate = await _world.Enroll(_key);
        _world.SetState(certificate, CertificateState.Revoked);
        Assert.Throws<DbUpdateException>(() => _world.SetState(certificate, CertificateState.Active));
        Assert.Equal(CertificateState.Revoked, _world.Record(certificate).State);
    }

    [Fact]
    public async Task Database_itself_refuses_to_open_a_used_code_again()
    {
        await _world.Enroll(_key);
        var used = Assert.Single(_world.Store.Current.Codes.Values);
        Assert.Throws<DbUpdateException>(() => Database.Run(s =>
        {
            s.Save(used with { State = EnrollmentCodeState.Open });
            return 0;
        }));
    }

    [Fact]
    public async Task Database_itself_refuses_to_give_a_key_to_another_device()
    {
        await _world.Enroll(_key);
        var known = Assert.Single(_world.Store.Current.Keys.Values);
        Assert.Throws<DbUpdateException>(() => Database.Run(s =>
        {
            s.Save(known with { DeviceId = _world.OtherDevice.Id });
            return 0;
        }));
    }

    [Fact]
    public async Task Database_itself_refuses_two_requests_in_progress_for_a_key()
    {
        await _world.BeginEnroll(await _world.Open(), World.Request(_key));
        var started = Assert.Single(_world.Store.Current.Enrollments.Values);
        Assert.Throws<DbUpdateException>(() => Database.Run(s =>
        {
            s.Save(started with { Id = Guid.NewGuid() });
            return 0;
        }));
    }

    [Fact]
    public async Task Database_itself_refuses_a_serial_number_used_twice_by_an_authority()
    {
        var known = _world.Record(await _world.Enroll(_key));
        Assert.Throws<DbUpdateException>(() => Database.Run(s =>
        {
            s.Save(known with { Thumbprint = "other" });
            return 0;
        }));
    }

    [Fact]
    public void Device_names_differ_by_more_than_case()
    {
        Database.Run(s =>
        {
            s.Save(new Device(Guid.NewGuid(), "École"));
            return 0;
        });
        Assert.NotNull(Database.Run(s => s.FindDevice("éCOLE")));
        Assert.Throws<DbUpdateException>(() => Database.Run(s =>
        {
            s.Save(new Device(Guid.NewGuid(), "ÉCOLE"));
            return 0;
        }));
    }

    [Fact]
    public async Task Backup_is_a_complete_database_and_never_overwrites_a_file()
    {
        await _world.Enroll(_key);
        var target = Database.File + ".backup";
        await Database.Store.BackupAsync(target, Cancellation);
        using (var copy = SqliteStore.Open(target, _world.Clock))
        {
            Assert.Single(await copy.ChangeAsync(s => s.ListActiveCertificates(), Cancellation));
        }

        await Assert.ThrowsAsync<IOException>(() => Database.Store.BackupAsync(target, Cancellation));
    }

    [Fact]
    public async Task Restored_backup_stops_the_issuance_when_it_is_first_opened()
    {
        var (plain, stopped) = (Database.File + ".1", Database.File + ".2");
        await Database.Store.BackupAsync(plain, Cancellation);
        Database.Run(s => IssuanceControl.Stop(s, "drill", World.Operator, _world.Clock.Now));
        await Database.Store.BackupAsync(stopped, Cancellation);
        Assert.Equal(RestoreState.None, Database.Run(s => s.FindIssuanceStop())!.Restore);

        var restoredAt = _world.Clock.Now += TimeSpan.FromDays(3);
        await Open(plain, new("The database was restored from a backup.", null, restoredAt) { Restore = RestoreState.RecordsNotRead });

        // The reason of the first stop is still to be dealt with.
        await Open(stopped, Database.Run(s => s.FindIssuanceStop())! with { Restore = RestoreState.RecordsNotRead });

        // Once an administrator has resumed the issuance, a restart does not stop it again.
        using var again = SqliteStore.Open(plain, _world.Clock);
        await again.ChangeAsync(s => IssuanceControl.Resume(s, World.Operator, _world.Clock.Now, true), Cancellation);
        again.Dispose();
        using var last = SqliteStore.Open(plain, _world.Clock);
        Assert.Null(await last.ChangeAsync(s => s.FindIssuanceStop(), Cancellation));

        async Task Open(string file, IssuanceStop expected)
        {
            for (var i = 0; i < 2; i++)
            {
                using var store = SqliteStore.Open(file, _world.Clock);
                Assert.Equal(expected, await store.ChangeAsync(s => s.FindIssuanceStop(), Cancellation));
                var restored = await store.ChangeAsync(
                    s => s.ListAuditEvents().Where(e => e.Entry.Action == AuditAction.DatabaseRestored).ToList(), Cancellation);
                Assert.Equal(
                    new AuditEntry(restoredAt, new(AuditAuthorKind.Service), AuditAction.DatabaseRestored, AuditResult.Success),
                    Assert.Single(restored).Entry);
            }
        }
    }

    [Fact]
    public void Database_of_a_newer_version_is_refused()
    {
        Database.Run(s => s.Context.Database.ExecuteSqlRaw(
            "INSERT INTO __EFMigrationsHistory VALUES ('99990101000000_Future', '99.0')"));
        Database.Store.Dispose();
        Assert.Throws<InvalidOperationException>(() => SqliteStore.Open(Database.File, _world.Clock));
    }

    [Fact]
    public void Migration_starts_with_a_backup()
    {
        // The first migration runs again. It fails because its tables exist, which also shows that the backup is first.
        Database.Run(s => s.Context.Database.ExecuteSqlRaw(
            "DELETE FROM __EFMigrationsHistory WHERE MigrationId = (SELECT min(MigrationId) FROM __EFMigrationsHistory)"));
        Database.Store.Dispose();
        Assert.ThrowsAny<Exception>(() => SqliteStore.Open(Database.File, _world.Clock));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(Database.File)!, "test.db.*.bak"));

        // This copy may be restored as well.
        using var backup = new SqliteConnection(
            $"Data Source={Directory.GetFiles(Path.GetDirectoryName(Database.File)!, "test.db.*.bak").Single()};Pooling=False");
        backup.Open();
        using var command = backup.CreateCommand();
        command.CommandText = "PRAGMA user_version";
        Assert.Equal(1L, command.ExecuteScalar());
    }

    [Fact]
    public async Task Stop_made_with_an_older_version_is_kept()
    {
        Database.Run(s => IssuanceControl.Stop(s, "drill", World.Operator, _world.Clock.Now));
        Database.Store.Dispose();
        using (var old = new StorageContext(new DbContextOptionsBuilder<StorageContext>()
            .UseSqlite($"Data Source={Database.File};Pooling=False").Options))
        {
            await old.GetService<IMigrator>().MigrateAsync("20261227093528_ShortenAuditLog", Cancellation);
        }

        using var store = SqliteStore.Open(Database.File, _world.Clock);
        Assert.Equal(
            new("drill", World.Operator.Name, _world.Clock.Now),
            await store.ChangeAsync(s => s.FindIssuanceStop(), Cancellation));
    }

    [Fact]
    public void Model_and_migrations_match() =>
        Assert.False(Database.Run(s => s.Context.Database.HasPendingModelChanges()));

    [Fact]
    public void Disk_writes_are_confirmed_and_references_are_checked()
    {
        Assert.Equal((2, 1, "wal"), Database.Run(s => (
            s.Context.Database.SqlQueryRaw<int>("SELECT synchronous AS Value FROM pragma_synchronous").Single(),
            s.Context.Database.SqlQueryRaw<int>("SELECT foreign_keys AS Value FROM pragma_foreign_keys").Single(),
            s.Context.Database.SqlQueryRaw<string>("SELECT journal_mode AS Value FROM pragma_journal_mode").Single())));
    }
}

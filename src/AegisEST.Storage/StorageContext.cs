//===============================================================================================================
// Name        : StorageContext.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Tables, links and unique values of the database.
// Description : Model of Entity Framework Core. The database refuses by itself what the program must never do,
//               such as two requests in progress for one key.
//===============================================================================================================

using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace AegisEST.Storage;

/// <summary>Tables of the database.</summary>
internal sealed class StorageContext(DbContextOptions<StorageContext> options) : DbContext(options)
{
    // One property for each table, in the order of Rows.cs.
    public DbSet<LabelRow> Labels => Set<LabelRow>();

    public DbSet<ProfileRow> Profiles => Set<ProfileRow>();

    public DbSet<DeviceRow> Devices => Set<DeviceRow>();

    public DbSet<DeviceProfileRow> DeviceProfiles => Set<DeviceProfileRow>();

    public DbSet<CodeRow> Codes => Set<CodeRow>();

    public DbSet<EnrollmentRow> Enrollments => Set<EnrollmentRow>();

    public DbSet<CertificateRow> Certificates => Set<CertificateRow>();

    public DbSet<KeyRow> Keys => Set<KeyRow>();

    public DbSet<AlertRow> Alerts => Set<AlertRow>();

    public DbSet<IssuanceStopRow> IssuanceStops => Set<IssuanceStopRow>();

    public DbSet<SentPositionRow> SentPositions => Set<SentPositionRow>();

    public DbSet<AuditRow> AuditEvents => Set<AuditRow>();

    public DbSet<UnknownCertificateRow> UnknownCertificates => Set<UnknownCertificateRow>();

    public DbSet<SettingRow> Settings => Set<SettingRow>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        // SQLite has no date type. Numbers of ticks in UTC can be compared.
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UtcTicksConverter>();
        configurationBuilder.Properties<Enum>().HaveConversion<string>();
    }

    // The database checks the most important rules a second time, in case the code has a defect: unique names, one
    // request in progress for a key, serial numbers used once, and links that cannot be broken.
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ProfileRow>().HasKey(p => p.Name);
        modelBuilder.Entity<LabelRow>(label =>
        {
            label.HasKey(l => l.Label);
            label.HasOne<ProfileRow>().WithMany().HasForeignKey(l => l.Profile).OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<DeviceRow>().HasIndex(d => d.NormalizedName).IsUnique();
        modelBuilder.Entity<DeviceProfileRow>(allowed =>
        {
            allowed.HasKey(a => new { a.DeviceId, a.Profile });
            allowed.Property(a => a.Subjects).HasConversion<BytesListConverter, BytesListComparer>();
            allowed.Property(a => a.AlternativeNames).HasConversion<BytesListConverter, BytesListComparer>();
            allowed.HasOne<DeviceRow>().WithMany().HasForeignKey(a => a.DeviceId).OnDelete(DeleteBehavior.Restrict);
            allowed.HasOne<ProfileRow>().WithMany().HasForeignKey(a => a.Profile).OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<CodeRow>(code =>
        {
            code.HasIndex(c => new { c.DeviceId, c.Profile });
            code.HasOne<DeviceRow>().WithMany().HasForeignKey(c => c.DeviceId).OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<EnrollmentRow>(enrollment =>
        {
            enrollment.HasIndex(e => e.PublicKeyHash);
            enrollment.HasIndex(e => new { e.DeviceId, e.Profile, e.StartedAt });
            enrollment.HasIndex(e => e.CertificateThumbprint).IsUnique();

            // Only one request in progress for a key, on any device.
            enrollment.HasIndex(e => e.PublicKeyHash, "IX_Enrollments_InProgress").IsUnique()
                .HasFilter("State IN ('Submitting', 'Pending', 'Unknown')");
            enrollment.HasOne<DeviceRow>().WithMany().HasForeignKey(e => e.DeviceId).OnDelete(DeleteBehavior.Restrict);
            enrollment.HasOne<CodeRow>().WithMany().HasForeignKey(e => e.CodeId).OnDelete(DeleteBehavior.Restrict);
            enrollment.HasOne<CertificateRow>().WithOne()
                .HasForeignKey<EnrollmentRow>(e => e.CertificateThumbprint).OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<CertificateRow>(certificate =>
        {
            certificate.HasKey(c => c.Thumbprint);
            certificate.HasIndex(c => new { c.IssuerHash, c.SerialNumber }).IsUnique();
            certificate.HasIndex(c => c.State);
            certificate.HasOne<DeviceRow>().WithMany().HasForeignKey(c => c.DeviceId)
                .OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<KeyRow>(key =>
        {
            key.HasKey(k => k.PublicKeyHash);
            key.HasOne<DeviceRow>().WithMany().HasForeignKey(k => k.DeviceId).OnDelete(DeleteBehavior.Restrict);
        });
        modelBuilder.Entity<AlertRow>().HasOne<EnrollmentRow>().WithMany()
            .HasForeignKey(a => a.EnrollmentId).OnDelete(DeleteBehavior.Restrict);

        modelBuilder.Entity<UnknownCertificateRow>().HasKey(c => c.SerialNumber);

        modelBuilder.Entity<IssuanceStopRow>().Property(s => s.Id).ValueGeneratedNever();

        modelBuilder.Entity<SentPositionRow>().HasKey(p => p.Server);

        modelBuilder.Entity<SettingRow>().HasKey(s => s.Name);

        // No link to the other tables: the log keeps what was true at the time. Triggers refuse any change.
        modelBuilder.Entity<AuditRow>(audit =>
        {
            audit.HasKey(a => a.Sequence);
            audit.Property(a => a.Sequence).ValueGeneratedNever();
            audit.HasIndex(a => a.Device);
        });
    }

    /// <summary>Stores a date as a number.</summary>
    private sealed class UtcTicksConverter()
        : ValueConverter<DateTimeOffset, long>(d => d.UtcTicks, t => new DateTimeOffset(t, TimeSpan.Zero));

    /// <summary>Stores a list of encoded names as JSON.</summary>
    private sealed class BytesListConverter() : ValueConverter<IReadOnlyList<byte[]>, string>(
        l => JsonSerializer.Serialize(l, JsonSerializerOptions.Default),
        t => JsonSerializer.Deserialize<byte[][]>(t, JsonSerializerOptions.Default)!);

    // Lists are replaced, never changed in place.
    private sealed class BytesListComparer() : ValueComparer<IReadOnlyList<byte[]>>(
        (a, b) => ReferenceEquals(a, b) || (a != null && b != null && AreEqual(a, b)), l => l.Count, l => l)
    {
        private static bool AreEqual(IReadOnlyList<byte[]> a, IReadOnlyList<byte[]> b) =>
            a.Count == b.Count && a.Zip(b).All(p => p.First.AsSpan().SequenceEqual(p.Second));
    }
}

/// <summary>Lets the migration tool create the context.</summary>
internal sealed class StorageContextFactory : IDesignTimeDbContextFactory<StorageContext>
{
    public StorageContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<StorageContext>().UseSqlite().Options);
}

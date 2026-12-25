using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AegisEST.Storage.Migrations
{
    /// <summary>Rules that the database enforces by itself, in case the code has a mistake.</summary>
    public partial class ProtectRecords : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE TRIGGER Certificates_StayRevoked BEFORE UPDATE ON Certificates
                WHEN OLD.State = 'Revoked' AND NEW.State <> 'Revoked'
                BEGIN SELECT RAISE(ABORT, 'A revoked certificate cannot change state.'); END;
                """);
            migrationBuilder.Sql("""
                CREATE TRIGGER Certificates_KeepDevice BEFORE UPDATE ON Certificates
                WHEN OLD.DeviceId <> NEW.DeviceId
                BEGIN SELECT RAISE(ABORT, 'A certificate cannot change device.'); END;
                """);
            migrationBuilder.Sql("""
                CREATE TRIGGER Keys_KeepDevice BEFORE UPDATE ON Keys
                WHEN OLD.DeviceId <> NEW.DeviceId
                BEGIN SELECT RAISE(ABORT, 'A key cannot change device.'); END;
                """);
            migrationBuilder.Sql("""
                CREATE TRIGGER Codes_StayClosed BEFORE UPDATE ON Codes
                WHEN OLD.State IN ('Consumed', 'Cancelled') AND NEW.State <> OLD.State
                BEGIN SELECT RAISE(ABORT, 'A closed code cannot be used again.'); END;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP TRIGGER Codes_StayClosed;");
            migrationBuilder.Sql("DROP TRIGGER Keys_KeepDevice;");
            migrationBuilder.Sql("DROP TRIGGER Certificates_KeepDevice;");
            migrationBuilder.Sql("DROP TRIGGER Certificates_StayRevoked;");
        }
    }
}

using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AegisEST.Storage.Migrations
{
    /// <inheritdoc />
    public partial class RecordEvents : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AuditEvents",
                columns: table => new
                {
                    Sequence = table.Column<long>(type: "INTEGER", nullable: false),
                    At = table.Column<long>(type: "INTEGER", nullable: false),
                    AuthorKind = table.Column<string>(type: "TEXT", nullable: false),
                    AuthorName = table.Column<string>(type: "TEXT", nullable: true),
                    Action = table.Column<string>(type: "TEXT", nullable: false),
                    Result = table.Column<string>(type: "TEXT", nullable: false),
                    Source = table.Column<string>(type: "TEXT", nullable: true),
                    Device = table.Column<string>(type: "TEXT", nullable: true),
                    Profile = table.Column<string>(type: "TEXT", nullable: true),
                    SerialNumber = table.Column<string>(type: "TEXT", nullable: true),
                    OperationId = table.Column<Guid>(type: "TEXT", nullable: true),
                    Detail = table.Column<string>(type: "TEXT", nullable: true),
                    PreviousHash = table.Column<string>(type: "TEXT", nullable: false),
                    Hash = table.Column<string>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuditEvents", x => x.Sequence);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AuditEvents_Device",
                table: "AuditEvents",
                column: "Device");

            migrationBuilder.Sql("""
                CREATE TRIGGER AuditEvents_NoUpdate BEFORE UPDATE ON AuditEvents
                BEGIN SELECT RAISE(ABORT, 'The audit log cannot be changed.'); END;
                """);
            migrationBuilder.Sql("""
                CREATE TRIGGER AuditEvents_NoDelete BEFORE DELETE ON AuditEvents
                BEGIN SELECT RAISE(ABORT, 'The audit log cannot be changed.'); END;
                """);

            // Also refuses INSERT OR REPLACE, which does not run the previous trigger.
            migrationBuilder.Sql("""
                CREATE TRIGGER AuditEvents_KeepOrder BEFORE INSERT ON AuditEvents
                WHEN NEW.Sequence <> (SELECT COALESCE(MAX(Sequence), 0) + 1 FROM AuditEvents)
                    OR (NEW.Sequence > 1
                        AND NEW.PreviousHash <> (SELECT Hash FROM AuditEvents WHERE Sequence = NEW.Sequence - 1))
                BEGIN SELECT RAISE(ABORT, 'An event can only be added after the last one.'); END;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AuditEvents");
        }
    }
}

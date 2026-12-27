using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AegisEST.Storage.Migrations
{
    /// <inheritdoc />
    public partial class ShortenAuditLog : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // An event can only be removed from the beginning, and only if the last event of the log records it. The
            // text of that event is written by AuditChain: "Events up to 1200 removed. (...)". The conversion reads the
            // number and ignores what follows.
            migrationBuilder.Sql("DROP TRIGGER AuditEvents_NoDelete;");
            migrationBuilder.Sql("""
                CREATE TRIGGER AuditEvents_NoDelete BEFORE DELETE ON AuditEvents
                WHEN OLD.Sequence <> (SELECT MIN(Sequence) FROM AuditEvents)
                    OR NOT EXISTS (
                        SELECT 1 FROM AuditEvents
                        WHERE Sequence = (SELECT MAX(Sequence) FROM AuditEvents)
                            AND Action = 'AuditLogShortened' AND AuthorKind = 'Service'
                            AND Detail LIKE 'Events up to %'
                            AND CAST(SUBSTR(Detail, LENGTH('Events up to ') + 1) AS INTEGER) >= OLD.Sequence)
                BEGIN SELECT RAISE(ABORT, 'The audit log cannot be changed.'); END;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP TRIGGER AuditEvents_NoDelete;");
            migrationBuilder.Sql("""
                CREATE TRIGGER AuditEvents_NoDelete BEFORE DELETE ON AuditEvents
                BEGIN SELECT RAISE(ABORT, 'The audit log cannot be changed.'); END;
                """);
        }
    }
}

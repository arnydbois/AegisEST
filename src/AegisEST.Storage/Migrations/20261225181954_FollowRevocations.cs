using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AegisEST.Storage.Migrations
{
    /// <inheritdoc />
    public partial class FollowRevocations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "StateReason",
                table: "Devices",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "PublishedAt",
                table: "Certificates",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "RevocationAttemptedAt",
                table: "Certificates",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "RevocationAttempts",
                table: "Certificates",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "RevocationError",
                table: "Certificates",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "RevokedAt",
                table: "Certificates",
                type: "INTEGER",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "StateReason",
                table: "Devices");

            migrationBuilder.DropColumn(
                name: "PublishedAt",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "RevocationAttemptedAt",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "RevocationAttempts",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "RevocationError",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "RevokedAt",
                table: "Certificates");
        }
    }
}

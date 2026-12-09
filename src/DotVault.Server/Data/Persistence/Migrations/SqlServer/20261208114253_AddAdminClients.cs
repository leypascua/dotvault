using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DotVault.Server.Data.Persistence.Migrations.SqlServer
{
    /// <inheritdoc />
    public partial class AddAdminClients : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AdminClients",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    OAuthClientId = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    AllowedIpRanges = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: false),
                    Description = table.Column<string>(type: "nvarchar(512)", maxLength: 512, nullable: true),
                    CreatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    UpdatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AdminClients", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AdminClients_OAuthClientId",
                table: "AdminClients",
                column: "OAuthClientId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AdminClients");
        }
    }
}

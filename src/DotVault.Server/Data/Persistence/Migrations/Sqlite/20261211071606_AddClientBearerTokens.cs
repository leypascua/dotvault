using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DotVault.Server.Data.Persistence.Migrations.Sqlite
{
    /// <inheritdoc />
    public partial class AddClientBearerTokens : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "PreviousTokenExpiresAtUtc",
                table: "ContextClients",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousTokenHash",
                table: "ContextClients",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousTokenId",
                table: "ContextClients",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "TokenExpiresAtUtc",
                table: "ContextClients",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TokenHash",
                table: "ContextClients",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TokenId",
                table: "ContextClients",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "PreviousTokenExpiresAtUtc",
                table: "AdminClients",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousTokenHash",
                table: "AdminClients",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousTokenId",
                table: "AdminClients",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "TokenExpiresAtUtc",
                table: "AdminClients",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TokenHash",
                table: "AdminClients",
                type: "TEXT",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "TokenId",
                table: "AdminClients",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_ContextClients_PreviousTokenId",
                table: "ContextClients",
                column: "PreviousTokenId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ContextClients_TokenId",
                table: "ContextClients",
                column: "TokenId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AdminClients_PreviousTokenId",
                table: "AdminClients",
                column: "PreviousTokenId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AdminClients_TokenId",
                table: "AdminClients",
                column: "TokenId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_ContextClients_PreviousTokenId",
                table: "ContextClients");

            migrationBuilder.DropIndex(
                name: "IX_ContextClients_TokenId",
                table: "ContextClients");

            migrationBuilder.DropIndex(
                name: "IX_AdminClients_PreviousTokenId",
                table: "AdminClients");

            migrationBuilder.DropIndex(
                name: "IX_AdminClients_TokenId",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenExpiresAtUtc",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenHash",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenId",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "TokenExpiresAtUtc",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "TokenHash",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "TokenId",
                table: "ContextClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenExpiresAtUtc",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenHash",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "PreviousTokenId",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "TokenExpiresAtUtc",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "TokenHash",
                table: "AdminClients");

            migrationBuilder.DropColumn(
                name: "TokenId",
                table: "AdminClients");
        }
    }
}

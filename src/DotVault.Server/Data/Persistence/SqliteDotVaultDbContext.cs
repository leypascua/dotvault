using DotVault.Server.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace DotVault.Server.Data.Persistence;

public sealed class SqliteDotVaultDbContext(DbContextOptions<SqliteDotVaultDbContext> options)
    : DotVaultDbContext(options);

public sealed class SqliteDotVaultDbContextFactory : IDesignTimeDbContextFactory<SqliteDotVaultDbContext>
{
    public SqliteDotVaultDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable(ServerEnvVars.DbConnectionString)
            ?? $"Data Source={Path.Combine(Directory.GetCurrentDirectory(), "dotvault.db")}";

        var options = new DbContextOptionsBuilder<SqliteDotVaultDbContext>()
            .UseSqlite(connectionString)
            .Options;

        return new SqliteDotVaultDbContext(options);
    }
}

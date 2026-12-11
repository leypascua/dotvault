using DotVault.Server.Features.Onboarding;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace DotVault.Server.Data.Persistence;

public sealed class SqliteDotVaultDbContext(DbContextOptions<SqliteDotVaultDbContext> options)
    : DotVaultDbContext(options);

public sealed class SqliteDotVaultDbContextFactory : IDesignTimeDbContextFactory<SqliteDotVaultDbContext>
{
    public SqliteDotVaultDbContext CreateDbContext(string[] args)
    {
        var defaultConnectionString = $"Data Source={Path.Combine(Directory.GetCurrentDirectory(), "dotvault.db")}";
        var connectionString = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(args, defaultConnectionString);
        OnboardingDatabaseValidator.EnsureSqliteDirectoryIfPersistent(connectionString);
        var options = new DbContextOptionsBuilder<SqliteDotVaultDbContext>()
            .UseSqlite(connectionString)
            .Options;

        return new SqliteDotVaultDbContext(options);
    }
}

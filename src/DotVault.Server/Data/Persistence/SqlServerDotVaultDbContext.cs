using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace DotVault.Server.Data.Persistence;

public sealed class SqlServerDotVaultDbContext(DbContextOptions<SqlServerDotVaultDbContext> options)
    : DotVaultDbContext(options);

public sealed class SqlServerDotVaultDbContextFactory : IDesignTimeDbContextFactory<SqlServerDotVaultDbContext>
{
    public SqlServerDotVaultDbContext CreateDbContext(string[] args)
    {
        const string defaultConnectionString = "Server=(localdb)\\mssqllocaldb;Database=DotVaultDesign;Trusted_Connection=True;";
        var connectionString = DesignTimeConnectionStringResolver.Resolve<SqlServerDotVaultDbContext>(args, defaultConnectionString);
        var options = new DbContextOptionsBuilder<SqlServerDotVaultDbContext>()
            .UseSqlServer(connectionString)
            .Options;

        return new SqlServerDotVaultDbContext(options);
    }
}

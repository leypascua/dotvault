using DotVault.Server.Configuration;
using DotVault.Server.Features.Onboarding;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Data.Persistence;

public static class PersistenceRegistration
{
    public static IServiceCollection AddDotVaultPersistence(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var provider = configuration[$"{DotVaultServerOptions.SectionName}:Database:Provider"] ?? "Sqlite";
        if (string.Equals(provider, "Sqlite", StringComparison.OrdinalIgnoreCase))
            return RegisterSqlite(services, configuration)
                .AddHostedService<DatabaseSchemaVerificationHostedService>();

        if (string.Equals(provider, "SqlServer", StringComparison.OrdinalIgnoreCase))
            return RegisterSqlServer(services, configuration)
                .AddHostedService<DatabaseSchemaVerificationHostedService>();

        throw new InvalidOperationException($"Unsupported database provider '{provider}'. Use 'Sqlite' or 'SqlServer'.");
    }

    private static IServiceCollection RegisterSqlite(IServiceCollection services, IConfiguration configuration)
    {
        var initialConnectionString = DatabaseConnectionStringResolver.ResolveRequiredForContext(configuration, typeof(SqliteDotVaultDbContext));
        OnboardingDatabaseValidator.EnsureSqliteDirectoryIfPersistent(initialConnectionString);
        services.AddDbContext<SqliteDotVaultDbContext>((sp, options) =>
        {
            var resolved = DatabaseConnectionStringResolver.ResolveRequiredForContext(
                sp.GetRequiredService<IConfiguration>(), typeof(SqliteDotVaultDbContext));
            OnboardingDatabaseValidator.EnsureSqliteDirectoryIfPersistent(resolved);
            options.UseSqlite(resolved);
        });
        services.AddScoped<DotVaultDbContext>(sp => sp.GetRequiredService<SqliteDotVaultDbContext>());
        return services;
    }

    private static IServiceCollection RegisterSqlServer(IServiceCollection services, IConfiguration configuration)
    {
        _ = DatabaseConnectionStringResolver.ResolveRequiredForContext(configuration, typeof(SqlServerDotVaultDbContext));
        services.AddDbContext<SqlServerDotVaultDbContext>((sp, options) =>
            options.UseSqlServer(DatabaseConnectionStringResolver.ResolveRequiredForContext(
                sp.GetRequiredService<IConfiguration>(), typeof(SqlServerDotVaultDbContext))));
        services.AddScoped<DotVaultDbContext>(sp => sp.GetRequiredService<SqlServerDotVaultDbContext>());
        return services;
    }
}

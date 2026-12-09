using DotVault.Server.Configuration;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Data.Persistence;

public static class PersistenceRegistration
{
    public static IServiceCollection AddDotVaultPersistence(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var provider = configuration[$"{DotVaultServerOptions.SectionName}:Database:Provider"] ?? "Sqlite";
        var connectionString = configuration.GetConnectionString(DotVaultServerOptionsValidator.DbConnectionStringName)
            ?? throw new InvalidOperationException(
                $"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName} is required.");

        if (string.Equals(provider, "Sqlite", StringComparison.OrdinalIgnoreCase))
            return RegisterSqlite(services, connectionString)
                .AddHostedService<DatabaseSchemaVerificationHostedService>();

        if (string.Equals(provider, "SqlServer", StringComparison.OrdinalIgnoreCase))
            return RegisterSqlServer(services, connectionString)
                .AddHostedService<DatabaseSchemaVerificationHostedService>();

        throw new InvalidOperationException($"Unsupported database provider '{provider}'. Use 'Sqlite' or 'SqlServer'.");
    }

    private static IServiceCollection RegisterSqlite(IServiceCollection services, string connectionString)
    {
        services.AddDbContext<SqliteDotVaultDbContext>(options => options.UseSqlite(connectionString));
        services.AddScoped<DotVaultDbContext>(sp => sp.GetRequiredService<SqliteDotVaultDbContext>());
        return services;
    }

    private static IServiceCollection RegisterSqlServer(IServiceCollection services, string connectionString)
    {
        services.AddDbContext<SqlServerDotVaultDbContext>(options => options.UseSqlServer(connectionString));
        services.AddScoped<DotVaultDbContext>(sp => sp.GetRequiredService<SqlServerDotVaultDbContext>());
        return services;
    }
}

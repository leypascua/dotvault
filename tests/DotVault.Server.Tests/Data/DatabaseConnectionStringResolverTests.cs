using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DotVault.Server.Tests.Data;

public sealed class DatabaseConnectionStringResolverTests : IDisposable
{
    private readonly string _tempDir;

    public DatabaseConnectionStringResolverTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-conn-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void Resolve_PrefersProviderSpecificConnectionString_ThenCanonical_ThenEnvFallback()
    {
        var fullConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DatabaseConnectionStringResolver.SqliteContextFullName}"] = "Data Source=sqlite-specific.db",
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "Data Source=canonical.db",
                [ServerEnvVars.DbConnectionString] = "Data Source=env.db"
            })
            .Build();

        Assert.Equal("Data Source=sqlite-specific.db", DatabaseConnectionStringResolver.Resolve(fullConfig, "Sqlite", _ => "Data Source=proc.db"));
        Assert.Equal("Data Source=canonical.db", DatabaseConnectionStringResolver.Resolve(fullConfig, "SqlServer", _ => "Data Source=proc.db"));

        var shortNameConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DatabaseConnectionStringResolver.SqlServerContextShortName}"] = "Server=short;Database=dv;",
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "Server=canonical;Database=dv;"
            })
            .Build();

        Assert.Equal("Server=short;Database=dv;", DatabaseConnectionStringResolver.Resolve(shortNameConfig, "SqlServer", _ => null));
    }

    [Fact]
    public void Resolve_WhenConfigurationConnectionStringIsEmpty_FallsBackToEnvironmentVariable()
    {
        var configWithEmpty = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "   "
            })
            .Build();

        var fromProcessEnv = DatabaseConnectionStringResolver.Resolve(
            configWithEmpty,
            "Sqlite",
            key => key == ServerEnvVars.DbConnectionString ? "Data Source=from-proc-env.db" : null);

        Assert.Equal("Data Source=from-proc-env.db", fromProcessEnv);

        var configWithEnvEntry = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "",
                [ServerEnvVars.DbConnectionString] = "Data Source=from-config-env.db"
            })
            .Build();

        Assert.Equal("Data Source=from-config-env.db", DatabaseConnectionStringResolver.Resolve(configWithEnvEntry, "Sqlite", _ => "Data Source=proc.db"));
        Assert.Null(DatabaseConnectionStringResolver.Resolve(configWithEmpty, "Sqlite", _ => null));
    }

    [Fact]
    public void AddDotVaultPersistence_ResolvesFromDiIConfiguration_AndFallsBackToEnvironment()
    {
        var sqliteConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DotVault:Server:Database:Provider"] = "Sqlite",
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "Data Source=from-iconfig.db"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(sqliteConfig);
        services.AddDotVaultPersistence(sqliteConfig);
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DotVaultDbContext>();

        Assert.IsType<SqliteDotVaultDbContext>(db);
        Assert.Equal("Data Source=from-iconfig.db", db.Database.GetConnectionString());

        var envFallbackConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DotVault:Server:Database:Provider"] = "SqlServer",
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "   ",
                [ServerEnvVars.DbConnectionString] = "Server=env-sql;Database=DotVault;"
            })
            .Build();

        var sqlServices = new ServiceCollection();
        sqlServices.AddSingleton<IConfiguration>(envFallbackConfig);
        sqlServices.AddDotVaultPersistence(envFallbackConfig);
        using var sqlProvider = sqlServices.BuildServiceProvider();
        using var sqlScope = sqlProvider.CreateScope();
        var sqlDb = sqlScope.ServiceProvider.GetRequiredService<DotVaultDbContext>();

        Assert.IsType<SqlServerDotVaultDbContext>(sqlDb);
        var sqlBuilder = new SqlConnectionStringBuilder(sqlDb.Database.GetConnectionString());
        Assert.Equal("env-sql", sqlBuilder.DataSource);
        Assert.Equal("DotVault", sqlBuilder.InitialCatalog);
    }

    [Fact]
    public void DesignTimeResolver_UsesIConfigurationFirst_ThenFallsBackToEnvAndDefault()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING:-}",
                "SqlServerDotVaultDbContext": "Server=from-appsettings;Database=DotVault;"
              }
            }
            """);
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.Development.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": "Data Source=from-dev-appsettings.db"
              }
            }
            """);

        var devEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Development",
            [ServerEnvVars.DbConnectionString] = "Data Source=from-env.db"
        };

        var sqliteFromDevJson = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(
            [], "Data Source=default.db", devEnv, _tempDir, _tempDir);
        var sqlFromSpecificJson = DesignTimeConnectionStringResolver.Resolve<SqlServerDotVaultDbContext>(
            [], "Server=default;", devEnv, _tempDir, _tempDir);

        Assert.Equal("Data Source=from-dev-appsettings.db", sqliteFromDevJson);
        Assert.Equal("Server=from-appsettings;Database=DotVault;", sqlFromSpecificJson);

        var prodEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Production",
            [ServerEnvVars.DbConnectionString] = "Data Source=from-prod-env.db"
        };

        var sqliteFallbackToEnv = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(
            [], "Data Source=default.db", prodEnv, _tempDir, _tempDir);
        Assert.Equal("Data Source=from-prod-env.db", sqliteFallbackToEnv);

        var emptyEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Production"
        };

        var sqliteFallbackToDefault = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(
            [], "Data Source=default.db", emptyEnv, _tempDir, _tempDir);
        Assert.Equal("Data Source=default.db", sqliteFallbackToDefault);
    }

    [Fact]
    public void DesignTimeResolver_LoadsDotEnvAndHandlesCommandLineArgsSafely()
    {
        File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
              }
            }
            """);
        File.WriteAllText(Path.Combine(_tempDir, ".env.Staging"), "DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source=from-dotenv.db\n");

        var stagingEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Staging"
        };

        var fromDotEnv = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(
            ["--verbose"], "Data Source=default.db", stagingEnv, _tempDir, _tempDir);
        Assert.Equal("Data Source=from-dotenv.db", fromDotEnv);

        var fromCliArgs = DesignTimeConnectionStringResolver.Resolve<SqliteDotVaultDbContext>(
            ["--ConnectionStrings:SqliteDotVaultDbContext=Data Source=from-cli.db", "--dangling"],
            "Data Source=default.db",
            stagingEnv,
            _tempDir,
            _tempDir);
        Assert.Equal("Data Source=from-cli.db", fromCliArgs);
    }

    [Fact]
    public void DesignTimeFactories_ResolveConnectionStringFromCommandLineConfiguration()
    {
        using var sqliteDb = new SqliteDotVaultDbContextFactory().CreateDbContext(
            ["--ConnectionStrings:SqliteDotVaultDbContext=Data Source=factory-cli.db"]);
        Assert.Equal("Data Source=factory-cli.db", sqliteDb.Database.GetConnectionString());

        using var sqlServerDb = new SqlServerDotVaultDbContextFactory().CreateDbContext(
            ["--ConnectionStrings:SqlServerDotVaultDbContext", "Server=factory-cli;Database=DotVault;"]);
        var sqlBuilder = new SqlConnectionStringBuilder(sqlServerDb.Database.GetConnectionString());
        Assert.Equal("factory-cli", sqlBuilder.DataSource);
        Assert.Equal("DotVault", sqlBuilder.InitialCatalog);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}

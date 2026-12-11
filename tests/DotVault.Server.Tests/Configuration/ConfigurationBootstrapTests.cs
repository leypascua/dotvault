using DotVault.Server.Configuration;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class ConfigurationBootstrapTests
{
    [Fact]
    public void ResolveEnvironmentName_PrefersAspNetCoreThenDotNetThenProduction()
    {
        Assert.Equal("Staging", ConfigurationBootstrap.ResolveEnvironmentName(new Dictionary<string, string>
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Staging",
            ["DOTNET_ENVIRONMENT"] = "Development"
        }));
        Assert.Equal("Development", ConfigurationBootstrap.ResolveEnvironmentName(new Dictionary<string, string>
        {
            ["DOTNET_ENVIRONMENT"] = "Development"
        }));
        Assert.Equal("Production", ConfigurationBootstrap.ResolveEnvironmentName(new Dictionary<string, string>()));
    }

    [Fact]
    public void ResolveConfigurationDirectory_MissingConfiguredDirectory_ThrowsFast()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), "does-not-exist-" + Guid.NewGuid().ToString("N"));
        var env = new Dictionary<string, string>
        {
            ["DOTVAULT_SERVER_PRODUCTION_CONFIGURATION"] = missingPath
        };

        Assert.Throws<DirectoryNotFoundException>(() =>
            ConfigurationBootstrap.ResolveConfigurationDirectory("Production", env));
    }

    [Fact]
    public void ConfigureDotVaultConfiguration_AppliesFullPrecedenceAndPlaceholderExpansion()
    {
        var tempDir = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "appsettings.json"), """
                {
                  "ConnectionStrings": {
                    "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DB_CONN}"
                  },
                  "DotVault": {
                    "Server": {
                      "Database": { "Provider": "Sqlite" },
                      "Cache": { "SecretTtlMinutes": 10 },
                      "Auth": {
                        "OAuth": {
                          "MetadataAddress": "${OAUTH_META}",
                          "Issuer": "${OAUTH_ISSUER}",
                          "Audience": "${OAUTH_AUDIENCE:-dotvault-api}"
                        }
                      }
                    }
                  }
                }
                """);
            File.WriteAllText(Path.Combine(tempDir, "appsettings.Staging.json"), """
                {
                  "DotVault": { "Server": { "Cache": { "SecretTtlMinutes": 20 } } }
                }
                """);
            File.WriteAllText(Path.Combine(tempDir, ".env"), "DB_CONN=Data Source=base.db\nOAUTH_META=https://idp/.well-known\n");
            File.WriteAllText(Path.Combine(tempDir, ".env.Staging"), "OAUTH_ISSUER=https://idp-staging\n");

            var processEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["ASPNETCORE_ENVIRONMENT"] = "Staging",
                ["DOTVAULT_SERVER_STAGING_CONFIGURATION"] = tempDir,
                ["DB_CONN"] = "Data Source=override.db"
            };

            var builder = new ConfigurationBuilder();
            var context = builder.ConfigureDotVaultConfiguration(processEnv);
            var config = builder.Build();

            Assert.Equal("Staging", context.EnvironmentName);
            Assert.Equal(Path.GetFullPath(tempDir), context.ConfigurationDirectory);
            Assert.Equal("Data Source=override.db", config.GetConnectionString(DotVaultServerOptionsValidator.DbConnectionStringName));
            Assert.Equal("20", config["DotVault:Server:Cache:SecretTtlMinutes"]);
            Assert.Equal("https://idp/.well-known", config["DotVault:Server:Auth:OAuth:MetadataAddress"]);
            Assert.Equal("https://idp-staging", config["DotVault:Server:Auth:OAuth:Issuer"]);
            Assert.Equal("dotvault-api", config["DotVault:Server:Auth:OAuth:Audience"]);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ConfigureDotVaultConfiguration_UnresolvedRequiredPlaceholder_ThrowsInvalidOperation()
    {
        var tempDir = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "appsettings.json"), """{ "Value": "${REQUIRED_MISSING}" }""");
            var processEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["DOTVAULT_SERVER_PRODUCTION_CONFIGURATION"] = tempDir
            };

            var builder = new ConfigurationBuilder();
            var ex = Assert.Throws<InvalidOperationException>(() =>
                builder.ConfigureDotVaultConfiguration(processEnv));

            Assert.Contains("REQUIRED_MISSING", ex.Message);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void OptionsValidator_RejectsInvalidProviderAndMissingRequiredFields()
    {
        var config = new ConfigurationBuilder().Build();
        var validator = new DotVaultServerOptionsValidator(config, _ => null);
        var options = new DotVaultServerOptions
        {
            Database = new DatabaseOptions { Provider = "Postgres" },
            Cache = new CacheOptions { SecretTtlMinutes = 0 },
            KeyManagement = new KeyManagementOptions { Type = "", KekLifetimeDays = 0 }
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(result.Failures!, f => f.Contains("Provider"));
        Assert.Contains(result.Failures!, f => f.Contains("ConnectionStrings"));
        Assert.Contains(result.Failures!, f => f.Contains("SecretTtlMinutes"));
        Assert.Contains(result.Failures!, f => f.Contains("MetadataAddress"));
        Assert.Contains(result.Failures!, f => f.Contains("KekLifetimeDays"));
    }

    [Fact]
    public void OptionsValidator_FallsBackToEnvironmentVariableWhenConfigurationConnectionStringIsEmpty()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName}"] = "   "
            })
            .Build();
        var validator = new DotVaultServerOptionsValidator(
            config,
            key => key == ServerEnvVars.DbConnectionString ? "Data Source=env-fallback.db" : null);
        var options = new DotVaultServerOptions
        {
            Database = new DatabaseOptions { Provider = "Sqlite" },
            Cache = new CacheOptions { SecretTtlMinutes = 15 },
            Auth = new AuthOptions { Mode = AuthOptions.ModeBearer },
            KeyManagement = new KeyManagementOptions()
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    private static string CreateTempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dotvault-cfg-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}

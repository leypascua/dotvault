using DotVault.Server.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class StartupModeResolverTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _fallbackDir;

    public StartupModeResolverTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-mode-" + Guid.NewGuid().ToString("N"));
        _fallbackDir = Path.Combine(Path.GetTempPath(), "dotvault-mode-fb-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_fallbackDir);

        File.WriteAllText(Path.Combine(_fallbackDir, "appsettings.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
              },
              "DotVault": {
                "Server": {
                  "Auth": {
                    "OAuth": {
                      "MetadataAddress": "${DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS}",
                      "Issuer": "${DOTVAULT_SERVER_OAUTH_ISSUER}"
                    }
                  }
                }
              }
            }
            """);
    }

    [Fact]
    public void DetermineMode_ReturnsOnboardingWhenFreshDirectoryAndNoEnvVars()
    {
        var mode = StartupModeResolver.DetermineMode(
            _tempDir, "Production", new Dictionary<string, string>(), _fallbackDir);

        Assert.Equal(DotVaultStartupMode.Onboarding, mode);
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenEnvFileExistsEvenIfIncomplete()
    {
        File.WriteAllText(Path.Combine(_tempDir, ".env.Production"), "BROKEN=1\n");

        var mode = StartupModeResolver.DetermineMode(
            _tempDir, "Production", new Dictionary<string, string>(), _fallbackDir);

        Assert.Equal(DotVaultStartupMode.Normal, mode);
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenInitializedLockFlagIsSet_AndIgnoresLegacyName()
    {
        var legacy = new Dictionary<string, string> { ["DOTVAULT_INITIALIZED"] = "true" };
        Assert.Equal(DotVaultStartupMode.Onboarding, StartupModeResolver.DetermineMode(_tempDir, "Production", legacy, _fallbackDir));

        var env = new Dictionary<string, string> { ["DOTVAULT_SERVER_INITIALIZED"] = "true" };
        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenAllRequiredSettingsProvidedByProcessEnvAndSqliteExists()
    {
        var dbPath = CreateNonEmptySqliteFile("existing.db");
        var env = new Dictionary<string, string>
        {
            ["DOTVAULT_SERVER_DB_CONNECTION_STRING"] = $"Data Source={dbPath}",
            ["DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS"] = "https://idp.test/.well-known/openid-configuration",
            ["DOTVAULT_SERVER_OAUTH_ISSUER"] = "https://idp.test"
        };

        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
    }

    [Fact]
    public void DetermineMode_ReturnsOnboardingWhenSqliteFileIsMissingOrEmptyAndInitializedUnsetOrFalse()
    {
        var missingPath = Path.Combine(_tempDir, "nested", "missing", "dotvault.db");
        var missingEnv = new Dictionary<string, string>
        {
            [ServerEnvVars.DbProvider] = "Sqlite",
            [ServerEnvVars.DbConnectionString] = $"Data Source={missingPath}",
            [ServerEnvVars.AuthMode] = "Bearer"
        };
        Assert.Equal(DotVaultStartupMode.Onboarding, StartupModeResolver.DetermineMode(_tempDir, "Development", missingEnv, _fallbackDir));

        var explicitFalseEnv = new Dictionary<string, string>(missingEnv)
        {
            [ServerEnvVars.Initialized] = "false"
        };
        Assert.Equal(DotVaultStartupMode.Onboarding, StartupModeResolver.DetermineMode(_tempDir, "Development", explicitFalseEnv, _fallbackDir));

        var emptyPath = Path.Combine(_tempDir, "empty.db");
        File.WriteAllBytes(emptyPath, []);
        var emptyEnv = new Dictionary<string, string>
        {
            [ServerEnvVars.DbProvider] = "Sqlite",
            [ServerEnvVars.DbConnectionString] = $"Data Source={emptyPath}",
            [ServerEnvVars.AuthMode] = "Bearer"
        };
        Assert.Equal(DotVaultStartupMode.Onboarding, StartupModeResolver.DetermineMode(_tempDir, "Development", emptyEnv, _fallbackDir));
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenInitializedTrueEvenIfSqliteFileIsMissing()
    {
        var missingPath = Path.Combine(_tempDir, "not-created", "dotvault.db");
        var env = new Dictionary<string, string>
        {
            [ServerEnvVars.DbProvider] = "Sqlite",
            [ServerEnvVars.DbConnectionString] = $"Data Source={missingPath}",
            [ServerEnvVars.AuthMode] = "Bearer",
            [ServerEnvVars.Initialized] = "true"
        };

        Assert.Equal(DotVaultStartupMode.Normal, StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir));
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenConnectionStringEmptyInAppSettingsButEnvFallbackSet()
    {
        File.WriteAllText(Path.Combine(_fallbackDir, "appsettings.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": ""
              },
              "DotVault": {
                "Server": {
                  "Auth": { "Mode": "Bearer" }
                }
              }
            }
            """);

        var dbPath = CreateNonEmptySqliteFile("env-fallback.db");
        var env = new Dictionary<string, string>
        {
            [ServerEnvVars.DbConnectionString] = $"Data Source={dbPath}"
        };

        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
    }

    [Fact]
    public void DetermineMode_ReturnsNormalWhenSqlServerSettingsProvidedByProcessEnv()
    {
        var env = new Dictionary<string, string>
        {
            [ServerEnvVars.DbProvider] = "SqlServer",
            [ServerEnvVars.DbConnectionString] = "Server=localhost;Database=DotVault;Trusted_Connection=True;",
            [ServerEnvVars.AuthMode] = "Bearer"
        };

        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
    }

    private string CreateNonEmptySqliteFile(string fileName)
    {
        var path = Path.Combine(_tempDir, fileName);
        File.WriteAllBytes(path, "SQLite format 3\0"u8.ToArray());
        return path;
    }

    [Fact]
    public void ServerEnvVars_AllConstantsUseDotVaultServerPrefix()
    {
        var constants = typeof(ServerEnvVars)
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Select(f => (string)f.GetValue(null)!)
            .ToList();

        Assert.NotEmpty(constants);
        Assert.All(constants, name => Assert.StartsWith("DOTVAULT_SERVER_", name, StringComparison.Ordinal));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
        if (Directory.Exists(_fallbackDir))
            Directory.Delete(_fallbackDir, recursive: true);
    }
}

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
    public void DetermineMode_ReturnsNormalWhenAllRequiredSettingsProvidedByProcessEnv()
    {
        var env = new Dictionary<string, string>
        {
            ["DOTVAULT_SERVER_DB_CONNECTION_STRING"] = "Data Source=test.db",
            ["DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS"] = "https://idp.test/.well-known/openid-configuration",
            ["DOTVAULT_SERVER_OAUTH_ISSUER"] = "https://idp.test"
        };

        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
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

        var env = new Dictionary<string, string>
        {
            [ServerEnvVars.DbConnectionString] = "Data Source=env-fallback.db"
        };

        var mode = StartupModeResolver.DetermineMode(_tempDir, "Production", env, _fallbackDir);
        Assert.Equal(DotVaultStartupMode.Normal, mode);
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

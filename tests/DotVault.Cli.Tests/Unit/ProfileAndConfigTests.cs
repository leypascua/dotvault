using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Http;
using Xunit;

namespace DotVault.Cli.Tests.Unit;

public sealed class ProfileAndConfigTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dotvault-cli-unit-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public void ProfileStore_ProtectsClientSecretWithDpapiOnWindows_AndRoundTrips()
    {
        var store = new CliProfileStore(_tempDir);
        const string rawSecret = "super-secret-oauth-value-999";

        var data = new CliProfileStoreData
        {
            DefaultProfile = "prod",
            Profiles = new Dictionary<string, CliProfileEntry>(StringComparer.OrdinalIgnoreCase)
            {
                ["prod"] = new()
                {
                    EndpointUrl = "https://vault.prod.internal/DotVault",
                    TokenUrl = "https://idp.prod.internal/connect/token",
                    ClientId = "dotvault-admin-cli",
                    ProtectedClientSecret = RestrictedFileStore.ProtectSecret(rawSecret),
                    Scopes = "dotvault.admin",
                    Description = "Production IIS instance",
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                }
            }
        };

        var saved = store.Save(data);
        Assert.True(saved.IsSuccess);

        var diskContent = File.ReadAllText(store.ProfilesFilePath);
        if (OperatingSystem.IsWindows())
        {
            Assert.DoesNotContain(rawSecret, diskContent, StringComparison.Ordinal);
            Assert.Contains("dpapi:", diskContent, StringComparison.Ordinal);
        }

        var resolver = new ConnectionConfigResolver(store, _ => null);
        var resolved = resolver.Resolve(new ConnectionOverrides());
        Assert.True(resolved.IsSuccess);
        Assert.Equal("prod", resolved.Value.ProfileName);
        Assert.Equal("default", resolved.Value.SelectionSource);
        Assert.Equal("https://vault.prod.internal/DotVault", resolved.Value.EndpointUrl);
        Assert.Equal(rawSecret, resolved.Value.ClientSecret);
    }

    [Fact]
    public void ConnectionConfigResolver_EnforcesStrictMultiServerPrecedenceAndIsolation()
    {
        var store = new CliProfileStore(_tempDir);
        var saveResult = store.Save(new CliProfileStoreData
        {
            DefaultProfile = "dev",
            Profiles = new Dictionary<string, CliProfileEntry>(StringComparer.OrdinalIgnoreCase)
            {
                ["dev"] = new()
                {
                    EndpointUrl = "https://dev.vault.local",
                    TokenUrl = "https://dev.idp.local/token",
                    ClientId = "dev-admin",
                    ProtectedClientSecret = RestrictedFileStore.ProtectSecret("dev-secret")
                },
                ["prod"] = new()
                {
                    EndpointUrl = "https://prod.vault.local/DotVault",
                    TokenUrl = "https://prod.idp.local/token",
                    ClientId = "prod-admin",
                    ProtectedClientSecret = null
                }
            }
        });
        Assert.True(saveResult.IsSuccess);

        var envVars = new Dictionary<string, string?>
        {
            [ConnectionConfigResolver.ProfileEnvVar] = "prod"
        };
        var resolver = new ConnectionConfigResolver(store, key => envVars.GetValueOrDefault(key));

        // DOTVAULT_CLI_PROFILE selects prod and NEVER falls back to dev's secret
        var fromEnvProfile = resolver.Resolve(new ConnectionOverrides());
        Assert.True(fromEnvProfile.IsSuccess);
        Assert.Equal("prod", fromEnvProfile.Value.ProfileName);
        Assert.Equal(ConnectionConfigResolver.ProfileEnvVar, fromEnvProfile.Value.SelectionSource);
        Assert.Equal("https://prod.vault.local/DotVault", fromEnvProfile.Value.EndpointUrl);
        Assert.Equal("prod-admin", fromEnvProfile.Value.ClientId);
        Assert.Null(fromEnvProfile.Value.ClientSecret);

        // Explicit --profile overrides DOTVAULT_CLI_PROFILE
        var fromFlag = resolver.Resolve(new ConnectionOverrides(ProfileName: "dev"));
        Assert.True(fromFlag.IsSuccess);
        Assert.Equal("dev", fromFlag.Value.ProfileName);
        Assert.Equal("--profile", fromFlag.Value.SelectionSource);
        Assert.Equal("dev-secret", fromFlag.Value.ClientSecret);

        // Explicit unknown --profile fails closed instead of falling back
        var missing = resolver.Resolve(new ConnectionOverrides(ProfileName: "unknown-server"));
        Assert.True(missing.IsFailure);
        Assert.Equal("ProfileNotFound", missing.Error.Code);

        // Explicit --endpoint and --token override profile values
        var overridden = resolver.Resolve(new ConnectionOverrides(
            ProfileName: "dev",
            EndpointUrl: "https://override.vault.local/sub/",
            AccessToken: "jwt-override"));
        Assert.True(overridden.IsSuccess);
        Assert.Equal("https://override.vault.local/sub", overridden.Value.EndpointUrl);
        Assert.Equal("jwt-override", overridden.Value.AccessToken);
        Assert.Null(overridden.Value.ClientSecret);
    }

    [Theory]
    [InlineData("https://vault.example.com", "/api/v1/contexts", "https://vault.example.com/api/v1/contexts")]
    [InlineData("https://vault.example.com/", "api/v1/contexts", "https://vault.example.com/api/v1/contexts")]
    [InlineData("https://stage.host.com/DotVault", "/api/v1/contexts", "https://stage.host.com/DotVault/api/v1/contexts")]
    [InlineData("https://stage.host.com/DotVault/", "/health", "https://stage.host.com/DotVault/health")]
    public void DotVaultApiClient_CombineUrl_PreservesSubPathHosting(string endpoint, string path, string expected)
    {
        Assert.Equal(expected, DotVaultApiClient.CombineUrl(endpoint, path));
    }

    [Fact]
    public void CliEnvironmentVariables_UseConsistentDotVaultCliPrefix()
    {
        Assert.Equal("DOTVAULT_CLI_CONFIG_DIR", CliProfileStore.ConfigDirEnvVar);
        Assert.Equal("DOTVAULT_CLI_PROFILE", ConnectionConfigResolver.ProfileEnvVar);
        Assert.Equal("DOTVAULT_CLI_ENDPOINT_URL", ConnectionConfigResolver.EndpointEnvVar);
        Assert.Equal("DOTVAULT_CLI_ACCESS_TOKEN", ConnectionConfigResolver.AccessTokenEnvVar);
        Assert.Equal("DOTVAULT_CLI_OAUTH_TOKEN_URL", ConnectionConfigResolver.TokenUrlEnvVar);
        Assert.Equal("DOTVAULT_CLI_OAUTH_CLIENT_ID", ConnectionConfigResolver.ClientIdEnvVar);
        Assert.Equal("DOTVAULT_CLI_OAUTH_CLIENT_SECRET", ConnectionConfigResolver.ClientSecretEnvVar);
        Assert.Equal("DOTVAULT_CLI_OAUTH_SCOPES", ConnectionConfigResolver.ScopesEnvVar);
    }

    [Fact]
    public void ConnectionConfigResolver_ReadsDotVaultCliOverrides_AndIgnoresLegacyNames()
    {
        var legacyOnly = new Dictionary<string, string?> { ["DOTVAULT_ENDPOINT_URL"] = "https://legacy-ignored.local" };
        var legacyResolver = new ConnectionConfigResolver(new CliProfileStore(_tempDir), k => legacyOnly.GetValueOrDefault(k));
        Assert.Equal("MissingEndpoint", legacyResolver.Resolve(new ConnectionOverrides()).Error.Code);

        var env = new Dictionary<string, string?>
        {
            ["DOTVAULT_CLI_CONFIG_DIR"] = _tempDir,
            ["DOTVAULT_CLI_ENDPOINT_URL"] = "https://cli.vault.local/DotVault/",
            ["DOTVAULT_CLI_OAUTH_TOKEN_URL"] = "https://cli.idp.local/token",
            ["DOTVAULT_CLI_OAUTH_CLIENT_ID"] = "cli-admin",
            ["DOTVAULT_CLI_OAUTH_CLIENT_SECRET"] = "cli-secret",
            ["DOTVAULT_CLI_OAUTH_SCOPES"] = "dotvault.admin"
        };
        var store = new CliProfileStore(getEnv: k => env.GetValueOrDefault(k));
        var resolver = new ConnectionConfigResolver(store, k => env.GetValueOrDefault(k));

        var oauth = resolver.Resolve(new ConnectionOverrides());
        Assert.True(oauth.IsSuccess);
        Assert.Equal(Path.Combine(Path.GetFullPath(_tempDir), CliProfileStore.ProfilesFileName), store.ProfilesFilePath);
        Assert.Equal("https://cli.vault.local/DotVault", oauth.Value.EndpointUrl);
        Assert.Equal("https://cli.idp.local/token", oauth.Value.TokenUrl);
        Assert.Equal("cli-admin", oauth.Value.ClientId);
        Assert.Equal("cli-secret", oauth.Value.ClientSecret);
        Assert.Equal("dotvault.admin", oauth.Value.Scopes);

        env["DOTVAULT_CLI_ACCESS_TOKEN"] = "cli-jwt-token";
        var tokenMode = resolver.Resolve(new ConnectionOverrides());
        Assert.True(tokenMode.IsSuccess);
        Assert.Equal("cli-jwt-token", tokenMode.Value.AccessToken);
        Assert.Null(tokenMode.Value.ClientSecret);
    }
}

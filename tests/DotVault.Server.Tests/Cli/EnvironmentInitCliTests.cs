using System.Text.Json;
using DotVault.Cli.Core;
using DotVault.Server.Cli;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Tests.E2E;
using DotVault.Server.Tests.TestSupport;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DotVault.Server.Tests.Cli;

public sealed class EnvironmentInitCliTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _configDir;
    private readonly TestOidcServer _oidc = new();
    private readonly MutableTimeProvider _clock = new(new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero));

    public EnvironmentInitCliTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-cli-test-" + Guid.NewGuid().ToString("N"));
        _configDir = Path.Combine(_tempDir, "config");
        Directory.CreateDirectory(_configDir);
    }

    [Fact]
    public async Task PrepareCommand_CreatesTemplate_RespectsOverwriteAndForce()
    {
        var outputPath = Path.Combine(_tempDir, "dotvault.install.env");

        var (exit1, stdOut1, _) = await RunCliAsync(["prepare", "--output", outputPath, "--env", "Staging"]);
        Assert.Equal(0, exit1);
        Assert.True(File.Exists(outputPath));
        var content = File.ReadAllText(outputPath);
        Assert.Contains("DOTVAULT_SERVER_ENVIRONMENT=Staging", content);
        Assert.Contains("DOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING=", content);
        Assert.Contains("DOTVAULT_SERVER_RUNTIME_DB_CONNECTION_STRING=", content);
        Assert.Contains("DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS=", content);
        Assert.Contains("install --config", stdOut1);

        // Without --force fails
        var (exit2, _, stdErr2) = await RunCliAsync(["prepare", "--output", outputPath]);
        Assert.Equal(1, exit2);
        Assert.Contains("already exists", stdErr2);

        // With --force overwrites
        var (exit3, _, _) = await RunCliAsync(["prepare", "--output", outputPath, "--env", "Production", "--force"]);
        Assert.Equal(0, exit3);
        Assert.Contains("DOTVAULT_SERVER_ENVIRONMENT=Production", File.ReadAllText(outputPath));
    }

    [Fact]
    public async Task InstallCommand_MigratesDbVerifiesRuntimeAndOidc_WritesNonSecretMarkerAndDeletesTempFile()
    {
        var dbPath = Path.Combine(_tempDir, "vault.db");
        var kmsDir = Path.Combine(_tempDir, "kms");
        Directory.CreateDirectory(kmsDir);
        var ddlConn = $"Data Source={dbPath}";
        var runtimeConn = $"Data Source={dbPath};Mode=ReadWrite";
        var configPath = WriteInstallEnv(
            env: "Production",
            configDir: _configDir,
            kmsPath: kmsDir,
            provider: "Sqlite",
            installConn: ddlConn,
            runtimeConn: runtimeConn,
            metadataAddress: TestOidcServer.MetadataAddress,
            issuer: TestOidcServer.Issuer,
            requireHttps: true,
            pathBase: "/DotVault",
            forwardedHeaders: true);

        var (exit, stdOut, stdErr) = await RunCliAsync(["install", "--config", configPath]);
        Assert.Equal(0, exit);
        Assert.Contains("Verified runtime (DML) connection", stdOut);
        Assert.Contains("Deleted temporary installation config", stdOut);
        Assert.Equal(string.Empty, stdErr);

        // Temp config deleted automatically
        Assert.False(File.Exists(configPath));

        // Database migrated
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(ddlConn).Options;
        await using (var db = new SqliteDotVaultDbContext(opts))
            Assert.Empty(await db.Database.GetPendingMigrationsAsync());

        // Non-secret preparation marker written with prefills and ZERO connection strings
        var markerPath = InstallationPreparationStore.GetMarkerPath(_configDir);
        Assert.True(File.Exists(markerPath));
        var rawMarker = File.ReadAllText(markerPath);
        Assert.DoesNotContain(dbPath, rawMarker, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Data Source", rawMarker, StringComparison.OrdinalIgnoreCase);

        var marker = InstallationPreparationStore.TryReadForEnvironment(_configDir, "Production");
        Assert.NotNull(marker);
        Assert.Equal("Sqlite", marker!.DatabaseProvider);
        Assert.NotEmpty(marker.AppliedMigrations);
        Assert.Equal(TestOidcServer.MetadataAddress, marker.Defaults?.OAuthMetadataAddress);
        Assert.Equal(TestOidcServer.Issuer, marker.Defaults?.OAuthIssuer);
        Assert.Equal(true, marker.Defaults?.OAuthRequireHttpsMetadata);
        Assert.Equal(Path.GetFullPath(kmsDir), marker.Defaults?.KmsPath);
        Assert.Equal("/DotVault", marker.Defaults?.PathBase);
        Assert.Equal(true, marker.Defaults?.ForwardedHeadersEnabled);
    }

    [Fact]
    public async Task InstallCommand_KeepConfigFlag_RetainsTempFileWithWarning()
    {
        var dbPath = Path.Combine(_tempDir, "keep.db");
        var configPath = WriteInstallEnv(
            env: "Production",
            configDir: _configDir,
            kmsPath: null,
            provider: "Sqlite",
            installConn: $"Data Source={dbPath}",
            runtimeConn: null,
            metadataAddress: TestOidcServer.MetadataAddress,
            issuer: null,
            requireHttps: false);

        var (exit, _, stdErr) = await RunCliAsync(["install", "--config", configPath, "--keep-config"]);
        Assert.Equal(0, exit);
        Assert.True(File.Exists(configPath));
        Assert.Contains("Retained temporary installation config", stdErr);
    }

    [Fact]
    public async Task InstallCommand_FailsAndPreservesTempConfig_WhenOidcIssuerMismatchesOrAlreadyInitialized()
    {
        var dbPath = Path.Combine(_tempDir, "mismatch.db");
        var configPath = WriteInstallEnv(
            env: "Production",
            configDir: _configDir,
            kmsPath: null,
            provider: "Sqlite",
            installConn: $"Data Source={dbPath}",
            runtimeConn: null,
            metadataAddress: TestOidcServer.MetadataAddress,
            issuer: "https://wrong-issuer.example",
            requireHttps: false);

        var (exit1, _, stdErr1) = await RunCliAsync(["install", "--config", configPath]);
        Assert.Equal(1, exit1);
        Assert.Contains("does not match discovered issuer", stdErr1);
        Assert.True(File.Exists(configPath));
        Assert.Null(InstallationPreparationStore.TryReadForEnvironment(_configDir, "Production"));

        // Already initialized environment fails fast
        File.WriteAllText(Path.Combine(_configDir, ".env.Production"), "DOTVAULT_SERVER_INITIALIZED=true\n");
        var (exit2, _, stdErr2) = await RunCliAsync(["install", "--config", configPath]);
        Assert.Equal(1, exit2);
        Assert.Contains("already initialized", stdErr2);
        Assert.True(File.Exists(configPath));
    }

    [Fact]
    public async Task DatabaseMigrateCommand_AppliesMigrationsIdempotently_AndHonorsDeleteConfig()
    {
        var dbPath = Path.Combine(_tempDir, "day2.db");
        var conn = $"Data Source={dbPath}";

        // First run applies migrations via explicit args
        var (exit1, stdOut1, _) = await RunCliAsync(["database", "migrate", "--provider", "Sqlite", "--connection", conn]);
        Assert.Equal(0, exit1);
        Assert.Contains("Successfully applied", stdOut1);

        // Second run via --config --delete-config reports up to date and deletes temp config
        var cfgPath = Path.Combine(_tempDir, "migrate.env");
        File.WriteAllText(cfgPath, $"DOTVAULT_SERVER_DB_PROVIDER=Sqlite\nDOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING={conn}\n");
        var (exit2, stdOut2, _) = await RunCliAsync(["database", "migrate", "--config", cfgPath, "--delete-config"]);
        Assert.Equal(0, exit2);
        Assert.Contains("already up to date", stdOut2);
        Assert.False(File.Exists(cfgPath));
    }

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string[] args)
    {
        var stdOut = new StringWriter();
        var stdErr = new StringWriter();
        await using var sp = ServerCliHost.BuildServiceProvider(
            output: new ConsoleOutput(stdOut, stdErr),
            clock: _clock,
            configureOverrides: services =>
            {
                services.AddHttpClient(OnboardingOidcValidator.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => _oidc.CreateBackchannelHandler());
            });

        var exit = await sp.RunConsoleApplicationAsync(args);
        return (exit, stdOut.ToString(), stdErr.ToString());
    }

    private string WriteInstallEnv(
        string env,
        string configDir,
        string? kmsPath,
        string provider,
        string installConn,
        string? runtimeConn,
        string metadataAddress,
        string? issuer,
        bool requireHttps,
        string? pathBase = null,
        bool forwardedHeaders = false)
    {
        var path = Path.Combine(_tempDir, $"install-{Guid.NewGuid():N}.env");
        File.WriteAllText(path, $"""
            DOTVAULT_SERVER_ENVIRONMENT={env}
            DOTVAULT_SERVER_CONFIG_DIR={configDir}
            DOTVAULT_SERVER_KMS_PATH={kmsPath ?? string.Empty}
            DOTVAULT_SERVER_DB_PROVIDER={provider}
            DOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING={installConn}
            DOTVAULT_SERVER_RUNTIME_DB_CONNECTION_STRING={runtimeConn ?? string.Empty}
            DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS={metadataAddress}
            DOTVAULT_SERVER_OAUTH_ISSUER={issuer ?? string.Empty}
            DOTVAULT_SERVER_OAUTH_REQUIRE_HTTPS_METADATA={(requireHttps ? "true" : "false")}
            DOTVAULT_SERVER_PATH_BASE={pathBase ?? string.Empty}
            DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED={(forwardedHeaders ? "true" : "false")}
            """);
        return path;
    }

    public void Dispose()
    {
        _oidc.Dispose();
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}

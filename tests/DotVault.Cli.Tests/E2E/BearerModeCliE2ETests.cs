using System.Net;
using System.Security.Cryptography;
using Xunit;
using DotVault.Cli.Commands;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Client;
using DotVault.Client.Secrets;
using DotVault.Server.Auth;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace DotVault.Cli.Tests.E2E;

[Collection("CliServerE2E")]
public sealed class BearerModeCliE2ETests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _cliConfigDir;

    public BearerModeCliE2ETests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dv-cli-bearer-e2e-" + Guid.NewGuid().ToString("N"));
        _cliConfigDir = Path.Combine(_tempDir, "cli-config");
        Directory.CreateDirectory(_cliConfigDir);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task BearerMode_EndToEnd_Profile_ClientsAddFileOnly_EnvApply_ClientRead_And_ZeroAdminEnvRotateToken()
    {
        using var server = new BearerServerFactory("X-DOTVAULT-Authorization");
        await server.EnsureMigratedAsync();
        var adminToken = await server.SeedAdminAsync("ops-admin", "127.0.0.1/32,::1/128");
        using var httpClient = server.CreateClient();

        var envVars = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var hostEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var endpoint = httpClient.BaseAddress!.ToString().TrimEnd('/');

        // 1. Configure CLI profile with built-in bearer token + custom auth header
        var profRes = await RunCliAsync(httpClient, envVars, hostEnv,
            "profile", "set", "prod-bearer",
            "--endpoint", endpoint,
            "--bearer-token", adminToken,
            "--auth-header", "X-DOTVAULT-Authorization",
            "--default");
        Assert.Equal(0, profRes.ExitCode);

        // 2. Initialize context & push a secret using custom auth header
        var initRes = await RunCliAsync(httpClient, envVars, hostEnv, "context", "init", "Acme.OrdersApi");
        Assert.True(initRes.ExitCode == 0, $"context init failed: {initRes.StdErr} {initRes.StdOut}");
        var secretsJson = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(secretsJson, """{"secrets":{"/ConnectionStrings":{"OrdersDb":"Server=prod;Pwd=secret"}}}""");
        var pushRes = await RunCliAsync(httpClient, envVars, hostEnv,
            "secrets", "push", secretsJson, "--context", "Acme.OrdersApi", "--env", "Production");
        Assert.True(pushRes.ExitCode == 0, $"push failed: {pushRes.StdErr} {pushRes.StdOut}");

        // 3. `clients add` in Bearer mode -> FILE-ONLY default (writes ready-to-go .env, never prints raw token to stdout/stderr)
        var clientEnvPath = Path.Combine(_tempDir, "orders-prod.env");
        var addRes = await RunCliAsync(httpClient, envVars, hostEnv,
            "clients", "add",
            "--context", "Acme.OrdersApi",
            "--client", "orders-api-prod",
            "--ip", "127.0.0.1/32,::1/128",
            "--ttl-days", "90",
            "--output-env", clientEnvPath);
        Assert.Equal(0, addRes.ExitCode);
        Assert.True(File.Exists(clientEnvPath));
        var generatedEnvText = File.ReadAllText(clientEnvPath);
        Assert.Contains("ENDPOINT_URL=" + endpoint, generatedEnvText, StringComparison.Ordinal);
        Assert.Contains("AUTH_HEADER=X-DOTVAULT-Authorization", generatedEnvText, StringComparison.Ordinal);
        Assert.Contains("AUTH_BEARER_TOKEN=dv_c_", generatedEnvText, StringComparison.Ordinal);

        var initialToken = generatedEnvText
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .First(l => l.StartsWith("AUTH_BEARER_TOKEN=", StringComparison.Ordinal))["AUTH_BEARER_TOKEN=".Length..];
        Assert.DoesNotContain(initialToken, addRes.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(initialToken, addRes.StdErr, StringComparison.Ordinal);

        // 4. Generate master key + encrypt `.env` -> `.envx` via `env apply` (and delete plaintext source)
        var keyFile = Path.Combine(_tempDir, "master.key");
        Assert.Equal(0, (await RunCliAsync(httpClient, envVars, hostEnv, "env", "keygen", "--output", keyFile)).ExitCode);

        var confDir = Path.Combine(_tempDir, "encrypted-conf");
        var applyRes = await RunCliAsync(httpClient, envVars, hostEnv,
            "env", "apply",
            "--context", "Acme.OrdersApi",
            "--env", "Production",
            "--source", clientEnvPath,
            "--encrypt-output", confDir,
            "--kms", "masterkey",
            "--master-key-file", keyFile,
            "--scope", "User",
            "--delete-source");
        Assert.Equal(0, applyRes.ExitCode);
        Assert.False(File.Exists(clientEnvPath));
        var envxPath = hostEnv["DV_ACME_ORDERSAPI_PRODUCTION_CONF"];
        Assert.EndsWith(".envx", envxPath, StringComparison.OrdinalIgnoreCase);

        // 5. DotVault.Client reads secret using DV_ACME_ORDERSAPI_PRODUCTION_CONF (.envx) + custom auth header!
        var clientEnv = new Dictionary<string, string?>
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = envxPath,
            ["DV_ACME_ORDERSAPI_PRODUCTION_MASTER_KEY_FILE"] = keyFile
        };
        var clientSettings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Production")
            .WithEnvironmentReader(k => clientEnv.GetValueOrDefault(k))
            .WithHttpClient(httpClient, disposeClient: false)
            .Build();
        using var sdkClient = new DotVaultClient(clientSettings);
        var secret1 = await sdkClient.Secrets().GetAsync(new GetSecretOptions { SecretPath = "/ConnectionStrings", SecretKey = "OrdersDb" });
        Assert.Equal("Server=prod;Pwd=secret", secret1.Value);

        // 6. Zero-Admin scheduled-task rotation: `dotvault env rotate-token` with an EMPTY CLI profile dir!
        var emptyCliDir = Path.Combine(_tempDir, "empty-cron-cli");
        Directory.CreateDirectory(emptyCliDir);
        var cronEnv = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = envxPath,
            ["DV_ACME_ORDERSAPI_PRODUCTION_MASTER_KEY_FILE"] = keyFile
        };
        var rotateRes = await RunCliWithConfigDirAsync(emptyCliDir, httpClient, cronEnv, hostEnv,
            "env", "rotate-token",
            "--context", "Acme.OrdersApi",
            "--env", "Production",
            "--grace-minutes", "0");
        Assert.Equal(0, rotateRes.ExitCode);
        Assert.DoesNotContain("dv_c_", rotateRes.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("dv_c_", rotateRes.StdErr, StringComparison.Ordinal);

        // 7. Existing DotVault.Client automatically reloads updated `.envx` (zero restart!) even though old token was immediately revoked!
        var secret2 = await sdkClient.Secrets().GetAsync(new GetSecretOptions { SecretPath = "/ConnectionStrings", SecretKey = "OrdersDb" });
        Assert.Equal("Server=prod;Pwd=secret", secret2.Value);

        // 8. Admin-clients add / list / rotate-token / remove
        var admin2TokenFile = Path.Combine(_tempDir, "admin2.token");
        var addAdmin = await RunCliAsync(httpClient, envVars, hostEnv,
            "admin-clients", "add", "--client", "ops-admin-2", "--ip", "127.0.0.1/32,::1/128", "--output", admin2TokenFile);
        Assert.Equal(0, addAdmin.ExitCode);
        var admin2Token = File.ReadAllText(admin2TokenFile).Trim();
        Assert.StartsWith("dv_a_", admin2Token, StringComparison.Ordinal);
        Assert.DoesNotContain(admin2Token, addAdmin.StdOut, StringComparison.Ordinal);

        Assert.Equal(0, (await RunCliAsync(httpClient, envVars, hostEnv, "admin-clients", "list")).ExitCode);
        Assert.Equal(0, (await RunCliAsync(httpClient, envVars, hostEnv, "admin-clients", "remove", "--client", "ops-admin-2")).ExitCode);
    }

    private Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(
        HttpClient httpClient,
        Dictionary<string, string?> envVars,
        Dictionary<string, string> recordedHostEnv,
        params string[] args) =>
        RunCliWithConfigDirAsync(_cliConfigDir, httpClient, envVars, recordedHostEnv, args);

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunCliWithConfigDirAsync(
        string configDir,
        HttpClient httpClient,
        Dictionary<string, string?> envVars,
        Dictionary<string, string> recordedHostEnv,
        params string[] args)
    {
        var output = new TestConsoleOutput();
        await using var sp = CliHost.BuildServiceProvider(
            output: output,
            httpClient: httpClient,
            configureOverrides: services =>
            {
                services.AddSingleton(_ => new CliProfileStore(configDir));
                services.AddSingleton(s => new ConnectionConfigResolver(
                    s.GetRequiredService<CliProfileStore>(),
                    name => envVars.TryGetValue(name, out var val) ? val : null));
                services.AddSingleton<IEnvironmentVariableWriter>(new RecordingEnvWriter(recordedHostEnv));
            });

        var exitCode = await sp.RunConsoleApplicationAsync(args);
        return (exitCode, output.StdOut, output.StdErr);
    }

    private sealed class RecordingEnvWriter(Dictionary<string, string> store) : IEnvironmentVariableWriter
    {
        public void Set(string name, string value, EnvironmentVariableTarget target) => store[name] = value;
    }

    private sealed class TestConsoleOutput : IConsoleOutput
    {
        private readonly List<string> _out = [];
        private readonly List<string> _err = [];
        public string StdOut => string.Join(Environment.NewLine, _out);
        public string StdErr => string.Join(Environment.NewLine, _err);
        public void WriteLine(string message) => _out.Add(message);
        public void WriteLine(string format, params object[] args) => _out.Add(string.Format(format, args));
        public void Info(string message) => _out.Add(message);
        public void Info(string format, params object[] args) => _out.Add(string.Format(format, args));
        public void Success(string message) => _out.Add(message);
        public void Success(string format, params object[] args) => _out.Add(string.Format(format, args));
        public void Warn(string message) => _err.Add(message);
        public void Warn(string format, params object[] args) => _err.Add(string.Format(format, args));
        public void Error(string message) => _err.Add(message);
        public void Error(string format, params object[] args) => _err.Add(string.Format(format, args));
        public void Debug(string format, params object[] args) => _out.Add(string.Format(format, args));
        public void Fatal(string format, params object[] args) => _err.Add(string.Format(format, args));
        public void Fatal(Exception ex) => _err.Add(ex.Message);
    }

    private sealed class BearerServerFactory : WebApplicationFactory<Program>
    {
        private readonly string _tempDir;
        private readonly string _dbPath;
        private readonly string? _prevEnv;
        private readonly string? _prevCfgDir;

        public BearerServerFactory(string? requestHeader)
        {
            _tempDir = Path.Combine(Path.GetTempPath(), "dv-cli-srv-bearer-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempDir);
            _dbPath = Path.Combine(_tempDir, "dotvault.db");

            File.WriteAllText(Path.Combine(_tempDir, ".env.Testing"), $"""
                DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source={_dbPath}
                DOTVAULT_SERVER_KMS_PATH={_tempDir}
                DOTVAULT_SERVER_AUTH_MODE=Bearer
                DOTVAULT_SERVER_AUTH_REQUEST_HEADER={requestHeader ?? string.Empty}
                """);

            File.WriteAllText(Path.Combine(_tempDir, "appsettings.json"), """
                {
                  "ConnectionStrings": {
                    "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
                  },
                  "DotVault": {
                    "Server": {
                      "Database": { "Provider": "Sqlite" },
                      "Cache": { "SecretTtlMinutes": 15 },
                      "Auth": {
                        "Mode": "${DOTVAULT_SERVER_AUTH_MODE:-OAuth}",
                        "RequestHeader": "${DOTVAULT_SERVER_AUTH_REQUEST_HEADER:-}",
                        "Bearer": {
                          "DefaultTokenLifetimeDays": 90,
                          "MaxTokenLifetimeDays": 365,
                          "DefaultRotationGraceMinutes": 60,
                          "AllowSelfRotation": true
                        }
                      },
                      "KeyManagement": {
                        "Type": "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server",
                        "KekLifetimeDays": 90,
                        "Options": { "Path": "${DOTVAULT_SERVER_KMS_PATH}" }
                      },
                      "TransportEncryption": { "Mode": "Optional" }
                    }
                  }
                }
                """);

            _prevEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
            _prevCfgDir = Environment.GetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION");
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _tempDir);
        }

        public async Task EnsureMigratedAsync()
        {
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite($"Data Source={_dbPath}").Options;
            await using var db = new SqliteDotVaultDbContext(opts);
            await db.Database.MigrateAsync();
        }

        public async Task<string> SeedAdminAsync(string clientId, string allowedIps)
        {
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite($"Data Source={_dbPath}").Options;
            await using var db = new SqliteDotVaultDbContext(opts);
            var now = DateTimeOffset.UtcNow;
            var admin = new AdminClient
            {
                Id = Guid.NewGuid(),
                OAuthClientId = clientId,
                AllowedIpRanges = allowedIps,
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            };
            var issued = BearerTokenService.IssueInitialToken(admin, BearerTokenKind.Admin, 90, now);
            db.AdminClients.Add(admin);
            await db.SaveChangesAsync();
            return issued.Token;
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services => services.AddTransient<IStartupFilter, LoopbackIpFilter>());
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing) return;
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _prevEnv);
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _prevCfgDir);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }

        private sealed class LoopbackIpFilter : IStartupFilter
        {
            public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
            {
                app.Use(async (ctx, nxt) =>
                {
                    ctx.Connection.RemoteIpAddress ??= IPAddress.Loopback;
                    await nxt();
                });
                next(app);
            };
        }
    }
}

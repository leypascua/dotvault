using System.Net;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Tests.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DotVault.Server.Tests.E2E;

public sealed class DotVaultTestFactory : WebApplicationFactory<Program>
{
    public const string RemoteIpHeader = "X-Test-Remote-Ip";

    private readonly string _tempDir;
    private readonly string? _prevAspNetEnv;
    private readonly string? _prevConfigDir;
    private bool _migrated;

    public DotVaultTestFactory() : this("Optional")
    {
    }

    internal DotVaultTestFactory(string transportEncryptionMode)
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        WriteTestConfiguration(_tempDir, transportEncryptionMode);

        _prevAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        _prevConfigDir = Environment.GetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION");
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
        Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _tempDir);
    }

    public MutableTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
    public TestOidcServer Oidc { get; } = new();
    public string KeysDatabasePath => Path.Combine(_tempDir, ".keys", "keks.db");

    public async Task EnsureDatabaseMigratedAsync()
    {
        if (_migrated)
            return;

        var dbPath = Path.Combine(_tempDir, "dotvault.db");
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>()
            .UseSqlite($"Data Source={dbPath}")
            .Options;
        await using var db = new SqliteDotVaultDbContext(opts);
        await db.Database.MigrateAsync();
        _migrated = true;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(Clock));
            services.AddTransient<IStartupFilter, TestRemoteIpStartupFilter>();
            services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, jwt =>
            {
                jwt.BackchannelHttpHandler = Oidc.CreateBackchannelHandler();
                jwt.TokenValidationParameters.LifetimeValidator = (notBefore, expires, _, _) =>
                {
                    var now = Clock.GetUtcNow().UtcDateTime;
                    return (notBefore is null || notBefore <= now) && (expires is null || expires > now);
                };
            });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing)
            return;

        Oidc.Dispose();
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _prevAspNetEnv);
        Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _prevConfigDir);
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    private static void WriteTestConfiguration(string dir, string transportEncryptionMode)
    {
        var dbPath = Path.Combine(dir, "dotvault.db");
        File.WriteAllText(Path.Combine(dir, ".env.Testing"), $"""
            DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source={dbPath}
            DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS={TestOidcServer.MetadataAddress}
            DOTVAULT_SERVER_OAUTH_ISSUER={TestOidcServer.Issuer}
            DOTVAULT_SERVER_KMS_PATH={dir}
            DOTVAULT_SERVER_TRANSPORT_ENCRYPTION_MODE={transportEncryptionMode}
            """);

        File.WriteAllText(Path.Combine(dir, "appsettings.json"), """
            {
              "ConnectionStrings": {
                "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
              },
              "DotVault": {
                "Server": {
                  "Database": { "Provider": "Sqlite" },
                  "Cache": { "SecretTtlMinutes": 15 },
                  "Auth": {
                    "OAuth": {
                      "MetadataAddress": "${DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS}",
                      "Issuer": "${DOTVAULT_SERVER_OAUTH_ISSUER}",
                      "Audience": "${DOTVAULT_SERVER_OAUTH_AUDIENCE:-dotvault-api}",
                      "RolesClaim": "roles",
                      "AdminRole": "dotvault.admin",
                      "ClientIdClaim": "azp",
                      "RequireHttpsMetadata": false
                    }
                  },
                  "KeyManagement": {
                    "Type": "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server",
                    "KekLifetimeDays": 90,
                    "Options": { "Path": "${DOTVAULT_SERVER_KMS_PATH}" }
                  },
                  "TransportEncryption": {
                    "Mode": "${DOTVAULT_SERVER_TRANSPORT_ENCRYPTION_MODE:-Optional}",
                    "KeyRotationHours": 24,
                    "KeyGraceMinutes": 15
                  }
                }
              }
            }
            """);
    }

    private sealed class TestRemoteIpStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (ctx, nextMiddleware) =>
            {
                var rawIp = ctx.Request.Headers[RemoteIpHeader].FirstOrDefault();
                ctx.Connection.RemoteIpAddress = IPAddress.TryParse(rawIp, out var parsed)
                    ? parsed
                    : IPAddress.Loopback;
                await nextMiddleware();
            });
            next(app);
        };
    }
}

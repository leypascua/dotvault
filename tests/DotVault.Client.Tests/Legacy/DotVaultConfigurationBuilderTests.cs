#if NETFRAMEWORK
using System.Collections.Specialized;
using System.Configuration;
using System.Net;
using DotVault.Client.Tests.Unit;
using Xunit;

namespace DotVault.Client.Tests.Legacy;

public sealed class DotVaultConfigurationBuilderTests : IDisposable
{
    private readonly string _tempDir;

    public DotVaultConfigurationBuilderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-legacy-cfg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void ProcessAppSettings_ExpandsPlaceholdersAndLeavesLiteralsUntouched()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);

        var section = new AppSettingsSection();
        section.Settings.Add("ApiUrl", "${API_URL}");
        section.Settings.Add("ApiTimeoutSeconds", "30");
        section.Settings.Add("WithDefault", "${MISSING_KEY:-fallback-val}");

        builder.ProcessConfigurationSection(section);

        Assert.Equal("https://api.prod.example", section.Settings["ApiUrl"].Value);
        Assert.Equal("30", section.Settings["ApiTimeoutSeconds"].Value);
        Assert.Equal("fallback-val", section.Settings["WithDefault"].Value);
    }

    [Fact]
    public void ProcessAppSettings_MissingSecretThrowsUnlessOptional()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);

        var strictBuilder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);
        var strictSection = new AppSettingsSection();
        strictSection.Settings.Add("Missing", "${DOES_NOT_EXIST}");

        var ex = Assert.Throws<DotVaultException>(() => strictBuilder.ProcessConfigurationSection(strictSection));
        Assert.Equal("MissingSecret", ex.ErrorCode);

        var optionalBuilder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Production",
            ["path"] = "/",
            ["optional"] = "true"
        }, client);
        var optionalSection = new AppSettingsSection();
        optionalSection.Settings.Add("Missing", "${DOES_NOT_EXIST}");

        optionalBuilder.ProcessConfigurationSection(optionalSection);
        Assert.Equal("${DOES_NOT_EXIST}", optionalSection.Settings["Missing"].Value);
    }

    [Fact]
    public void ProcessConnectionStrings_ReplacesByNameAndExpandsPlaceholders()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Production",
            ["path"] = "/ConnectionStrings"
        }, client);

        var section = new ConnectionStringsSection();
        section.ConnectionStrings.Add(new ConnectionStringSettings("OpsBackendDatabase", "server=(local);database=placeholder;"));
        section.ConnectionStrings.Add(new ConnectionStringSettings("HybridDb", "Server=sql;Password=${DB_PASS};"));
        section.ConnectionStrings.Add(new ConnectionStringSettings("UntouchedDb", "Server=local;"));

        builder.ProcessConfigurationSection(section);

        Assert.Equal("Server=prod;Database=ops;User Id=svc;", section.ConnectionStrings["OpsBackendDatabase"].ConnectionString);
        Assert.Equal("Server=sql;Password=s3cr3t;", section.ConnectionStrings["HybridDb"].ConnectionString);
        Assert.Equal("Server=local;", section.ConnectionStrings["UntouchedDb"].ConnectionString);
    }

    [Fact]
    public void ProcessConfigurationSection_DoesNotDeadlockSingleThreadedSynchronizationContext()
    {
        using var handler = CreateStubVaultHandler(asyncDelayMs: 25);
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);

        var prevContext = SynchronizationContext.Current;
        var hostileContext = new ThrowingSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(hostileContext);
        try
        {
            var section = new AppSettingsSection();
            section.Settings.Add("ApiUrl", "${API_URL}");

            builder.ProcessConfigurationSection(section);

            Assert.Equal("https://api.prod.example", section.Settings["ApiUrl"].Value);
            Assert.Equal(0, hostileContext.PostCount);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(prevContext);
        }
    }

    [Fact]
    public void ProcessConfigurationSection_ReadsLocalSecretsFileInDevelopmentMode()
    {
        var file = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(file, """
            {
              "context": "GreeNova.OpsBackend",
              "secrets": {
                "/": { "API_URL": "https://localhost:5055" },
                "/ConnectionStrings": { "OpsBackendDatabase": "Server=(localdb)\\MSSQLLocalDB;" }
              }
            }
            """);

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA_OPSBACKEND_DEVELOPMENT_LOCAL_SECRETS"] = file
        };

        var appBuilder = new DotVaultConfigurationBuilder
        {
            EnvironmentReaderOverride = k => env.TryGetValue(k, out var v) ? v : null
        };
        appBuilder.Initialize("OpsLocal", new NameValueCollection
        {
            ["context"] = "GreeNova.OpsBackend",
            ["environment"] = "Development",
            ["path"] = "/"
        });

        var appSection = new AppSettingsSection();
        appSection.Settings.Add("ApiUrl", "${API_URL}");
        appBuilder.ProcessConfigurationSection(appSection);

        Assert.Equal("https://localhost:5055", appSection.Settings["ApiUrl"].Value);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    private static DotVaultConfigurationBuilder CreateBuilder(NameValueCollection attrs, DotVaultClient client)
    {
        var builder = new DotVaultConfigurationBuilder { ClientFactoryOverride = () => client };
        builder.Initialize("TestBuilder", attrs);
        return builder;
    }

    private static DotVaultClient CreateTestClient(StubHttpMessageHandler handler) =>
        new(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithAccessToken("jwt")
            .WithHttpMessageHandler(handler)
            .Build());

    private static StubHttpMessageHandler CreateStubVaultHandler(int asyncDelayMs = 0) =>
        new(async (req, ct) =>
        {
            if (asyncDelayMs > 0)
                await Task.Delay(asyncDelayMs, ct);

            if (req.RequestUri!.Query.Contains("ConnectionStrings"))
            {
                return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    """{"context":"GreeNova.OpsBackend","environment":"Production","path":"/ConnectionStrings","secrets":{"OpsBackendDatabase":{"value":"Server=prod;Database=ops;User Id=svc;","version":2,"updatedAtUtc":"2026-12-08T00:00:00Z"},"DB_PASS":{"value":"s3cr3t","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}""");
            }

            return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"GreeNova.OpsBackend","environment":"Production","path":"/","secrets":{"API_URL":{"value":"https://api.prod.example","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}""");
        });

    private sealed class ThrowingSynchronizationContext : SynchronizationContext
    {
        public int PostCount { get; private set; }

        public override void Post(SendOrPostCallback d, object? state)
        {
            PostCount++;
            throw new InvalidOperationException("Sync-over-async attempted to marshal back to blocked SynchronizationContext.");
        }
    }
}
#endif

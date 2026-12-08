#if NET8_0_OR_GREATER
using System.Net;
using DotVault.Client.Tests.Unit;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace DotVault.Client.Tests.Modern;

public sealed class DotVaultConfigurationProviderTests : IDisposable
{
    private readonly string _tempDir;

    public DotVaultConfigurationProviderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-modern-cfg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Theory]
    [InlineData("/", "API_URL", "API_URL")]
    [InlineData("/", "Smtp__Host", "Smtp:Host")]
    [InlineData("/ConnectionStrings", "OpsBackendDatabase", "ConnectionStrings:OpsBackendDatabase")]
    [InlineData("/Logging/LogLevel", "Default", "Logging:LogLevel:Default")]
    public void MapConfigurationKey_MapsPathsAndDoubleUnderscores(string path, string key, string expected) =>
        Assert.Equal(expected, DotVaultConfigurationProvider.MapConfigurationKey(path, key));

    [Fact]
    public void AddDotVault_LoadsMultiplePathsIntoConfigurationAndSupportsGetConnectionString()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.Query.Contains("ConnectionStrings"))
            {
                return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    """{"context":"App","environment":"Production","path":"/ConnectionStrings","secrets":{"MainDb":{"value":"Server=prod;","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}"""));
            }

            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"App","environment":"Production","path":"/","secrets":{"API_URL":{"value":"https://api.prod","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"},"Smtp__Host":{"value":"smtp.internal","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}"""));
        });

        var config = new ConfigurationBuilder()
            .AddDotVault(opt =>
            {
                opt.Context = "App";
                opt.Environment = "Production";
                opt.HostUri = "https://vault.test";
                opt.AccessToken = "jwt";
                opt.Paths = ["/", "/ConnectionStrings"];
                opt.HttpMessageHandler = handler;
            })
            .Build();
        using var _ = config as IDisposable;

        Assert.Equal("https://api.prod", config["API_URL"]);
        Assert.Equal("smtp.internal", config["Smtp:Host"]);
        Assert.Equal("Server=prod;", config.GetConnectionString("MainDb"));
    }

    [Fact]
    public async Task PollingReload_FiresOnlyOnChangeAndRetainsLastKnownGoodOnError()
    {
        var phase = 0;
        var reloadEvents = 0;
        var pollErrors = 0;
        var reloadedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var handler = new StubHttpMessageHandler((_, _) =>
        {
            var current = Interlocked.Increment(ref phase);
            if (current <= 2) // Initial load + 1st poll: identical value (no reload)
                return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    """{"context":"App","environment":"Production","path":"/","secrets":{"API_URL":{"value":"https://v1","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}"""));

            if (current == 3) // 2nd poll: transient failure -> must retain v1
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));

            // 3rd poll: updated value -> must fire reload!
            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"App","environment":"Production","path":"/","secrets":{"API_URL":{"value":"https://v2","version":2,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}"""));
        });

        using var client = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithAccessToken("jwt")
            .WithRetryPolicy(0, TimeSpan.Zero)
            .WithHttpMessageHandler(handler)
            .Build());

        var config = new ConfigurationBuilder()
            .AddDotVault(client, opt =>
            {
                opt.Context = "App";
                opt.Environment = "Production";
                opt.Paths = ["/"];
                opt.MinimumReloadInterval = TimeSpan.FromMilliseconds(20);
                opt.ReloadInterval = TimeSpan.FromMilliseconds(40);
                opt.OnLoadException = ctx =>
                {
                    if (!ctx.IsInitialLoad)
                        Interlocked.Increment(ref pollErrors);
                };
            })
            .Build();
        using var _ = config as IDisposable;

        using var reg = config.GetReloadToken().RegisterChangeCallback(_ =>
        {
            Interlocked.Increment(ref reloadEvents);
            reloadedTcs.TrySetResult(true);
        }, null);

        Assert.Equal("https://v1", config["API_URL"]);
        var completed = await Task.WhenAny(reloadedTcs.Task, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(reloadedTcs.Task, completed);

        Assert.Equal("https://v2", config["API_URL"]);
        Assert.True(pollErrors >= 1);
        Assert.Equal(1, reloadEvents);
    }

    [Fact]
    public async Task AddDotVault_LocalSecretsModeWorksOfflineAndReloadsOnFileEdit()
    {
        var file = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(file, """{"context":"OpsApp","secrets":{"/":{"API_URL":"https://local-v1"}}}""");

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_OPSAPP_DEVELOPMENT_LOCAL_SECRETS"] = file
        };
        var reloadedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var config = new ConfigurationBuilder()
            .AddDotVault(opt =>
            {
                opt.Context = "OpsApp";
                opt.Environment = "Development";
                opt.Paths = ["/"];
                opt.EnvironmentReaderOverride = k => env.TryGetValue(k, out var v) ? v : null;
                opt.MinimumReloadInterval = TimeSpan.FromMilliseconds(20);
                opt.ReloadInterval = TimeSpan.FromMilliseconds(40);
            })
            .Build();
        using var _ = config as IDisposable;

        Assert.Equal("https://local-v1", config["API_URL"]);

        using var reg = config.GetReloadToken().RegisterChangeCallback(_ => reloadedTcs.TrySetResult(true), null);
        File.WriteAllText(file, """{"context":"OpsApp","secrets":{"/":{"API_URL":"https://local-v2"}}}""");

        var completed = await Task.WhenAny(reloadedTcs.Task, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(reloadedTcs.Task, completed);
        Assert.Equal("https://local-v2", config["API_URL"]);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
#endif

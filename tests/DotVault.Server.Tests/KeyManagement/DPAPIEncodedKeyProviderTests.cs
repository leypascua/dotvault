using DotVault.KeyManagement;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using DotVault.Server.Tests.TestSupport;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace DotVault.Server.Tests.KeyManagement;

public sealed class DPAPIEncodedKeyProviderTests
{
    [Fact]
    public async Task ProvisionWrapUnwrapAndRotateAfter90Days_RetainsHistoricalKekForUnwrapping()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero));
        try
        {
            using var provider = CreateProvider(tempDir, clock, lifetimeDays: 90);

            var kek1Meta = await provider.GetActiveKekMetadataAsync();
            Assert.True(kek1Meta.IsSuccess);
            Assert.True(File.Exists(Path.Combine(tempDir, ".keys", "keks.db")));
            Assert.Equal(clock.GetUtcNow().AddDays(90), kek1Meta.Value.ExpiresAtUtc);

            // Within 90 days, same active KEK is reused
            clock.Advance(TimeSpan.FromDays(45));
            var dek = EnvelopeCipher.GenerateDek();
            var wrappedUnderKek1 = await provider.WrapKeyAsync(dek);
            Assert.True(wrappedUnderKek1.IsSuccess);
            Assert.Equal(kek1Meta.Value.KekId, wrappedUnderKek1.Value.KekId);

            // After 90 days, a new KEK is generated while old KEK still unwraps existing DEKs
            clock.Advance(TimeSpan.FromDays(46));
            var kek2Meta = await provider.GetActiveKekMetadataAsync();
            Assert.True(kek2Meta.IsSuccess);
            Assert.NotEqual(kek1Meta.Value.KekId, kek2Meta.Value.KekId);

            var unwrapped = await provider.UnwrapKeyAsync(kek1Meta.Value.KekId, wrappedUnderKek1.Value.WrappedKey);
            Assert.True(unwrapped.IsSuccess);
            Assert.Equal(dek, unwrapped.Value);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task UnwrapKeyAsync_UnknownKekOrTamperedWrappedDek_ReturnsCryptoError()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero));
        try
        {
            using var provider = CreateProvider(tempDir, clock);
            var missing = await provider.UnwrapKeyAsync("non-existent-kek", new byte[40]);
            Assert.True(missing.IsFailure);
            Assert.Equal(ErrorKind.Crypto, missing.Error.Kind);

            var wrapped = await provider.WrapKeyAsync(EnvelopeCipher.GenerateDek());
            Assert.True(wrapped.IsSuccess);
            wrapped.Value.WrappedKey[^1] ^= 0xAA;

            var tampered = await provider.UnwrapKeyAsync(wrapped.Value.KekId, wrapped.Value.WrappedKey);
            Assert.True(tampered.IsFailure);
            Assert.Equal(ErrorKind.Crypto, tampered.Error.Kind);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ConcurrentRotation_CreatesOnlyOneActiveKek()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero));
        try
        {
            using var provider = CreateProvider(tempDir, clock);
            var tasks = Enumerable.Range(0, 12).Select(_ => provider.GetActiveKekMetadataAsync()).ToArray();
            var results = await Task.WhenAll(tasks);

            Assert.All(results, r => Assert.True(r.IsSuccess));
            var distinctIds = results.Select(r => r.Value!.KekId).Distinct().ToList();
            Assert.Single(distinctIds);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void KeyManagementRegistration_ResolvesDPAPIAdapterAndRejectsInvalidType()
    {
        var resolved = KeyManagementRegistration.ResolveProviderType(
            "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server");
        Assert.Equal(typeof(DPAPIEncodedKeyProvider), resolved);

        Assert.Throws<InvalidOperationException>(() =>
            KeyManagementRegistration.ResolveProviderType("NonExistent.Provider,DotVault.Server"));

        var tempDir = CreateTempDirectory();
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["DotVault:Server:KeyManagement:Type"] = "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server",
                    ["DotVault:Server:KeyManagement:Options:Path"] = tempDir
                })
                .Build();

            var services = new ServiceCollection();
            services.AddSingleton(new DotVaultBootstrapContext("Development", tempDir));
            services.Configure<DotVaultServerOptions>(config.GetSection(DotVaultServerOptions.SectionName));
            services.AddDotVaultKeyManagement(config);

            using var sp = services.BuildServiceProvider();
            var kms = sp.GetRequiredService<IKeyManagementProvider>();
            Assert.IsType<DPAPIEncodedKeyProvider>(kms);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static DPAPIEncodedKeyProvider CreateProvider(string baseDir, TimeProvider clock, int lifetimeDays = 90)
    {
        var options = Options.Create(new DotVaultServerOptions
        {
            KeyManagement = new KeyManagementOptions
            {
                KekLifetimeDays = lifetimeDays,
                Options = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) { ["Path"] = baseDir }
            }
        });
        return new DPAPIEncodedKeyProvider(options, new DotVaultBootstrapContext("Development", baseDir), clock);
    }

    private static string CreateTempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dotvault-kms-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}

using System.Security.Cryptography;
using DotVault.KeyManagement;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using DotVault.Server.Tests.TestSupport;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace DotVault.Server.Tests.KeyManagement;

public sealed class MasterKeyEncodedKeyProviderTests
{
    [Fact]
    public async Task ProvisionWrapUnwrapAndRotateAfter90Days_RetainsHistoricalKekForUnwrapping()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        var masterKey = GenerateBase64MasterKey();
        try
        {
            using var provider = CreateInlineProvider(tempDir, masterKey, clock, lifetimeDays: 90);
            var kek1 = await provider.GetActiveKekMetadataAsync();
            Assert.True(kek1.IsSuccess);
            Assert.True(File.Exists(Path.Combine(tempDir, ".keys", "keks.db")));
            Assert.Equal(clock.GetUtcNow().AddDays(90), kek1.Value.ExpiresAtUtc);

            clock.Advance(TimeSpan.FromDays(45));
            var dek = EnvelopeCipher.GenerateDek();
            var wrapped = await provider.WrapKeyAsync(dek);
            Assert.True(wrapped.IsSuccess);
            Assert.Equal(kek1.Value.KekId, wrapped.Value.KekId);

            clock.Advance(TimeSpan.FromDays(46));
            var kek2 = await provider.GetActiveKekMetadataAsync();
            Assert.True(kek2.IsSuccess);
            Assert.NotEqual(kek1.Value.KekId, kek2.Value.KekId);

            var unwrapped = await provider.UnwrapKeyAsync(kek1.Value.KekId, wrapped.Value.WrappedKey);
            Assert.True(unwrapped.IsSuccess);
            Assert.Equal(dek, unwrapped.Value);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task MasterKeyFile_TrimsWhitespaceAndPersistsAcrossProviderInstances()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        var keyFile = Path.Combine(tempDir, "master.key");
        await File.WriteAllTextAsync(keyFile, $"  {GenerateBase64MasterKey()}\r\n");
        try
        {
            var dek = EnvelopeCipher.GenerateDek();
            WrappedKeyResult wrapped;
            using (var writer = CreateFileProvider(tempDir, keyFile, clock))
            {
                var result = await writer.WrapKeyAsync(dek);
                Assert.True(result.IsSuccess);
                wrapped = result.Value;
            }

            using var reader = CreateFileProvider(tempDir, keyFile, clock);
            var unwrapped = await reader.UnwrapKeyAsync(wrapped.KekId, wrapped.WrappedKey);
            Assert.True(unwrapped.IsSuccess);
            Assert.Equal(dek, unwrapped.Value);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task WrongMasterKey_ReturnsCryptoErrorOnWrapAndUnwrap()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        try
        {
            WrappedKeyResult wrapped;
            using (var original = CreateInlineProvider(tempDir, GenerateBase64MasterKey(), clock))
            {
                var result = await original.WrapKeyAsync(EnvelopeCipher.GenerateDek());
                Assert.True(result.IsSuccess);
                wrapped = result.Value;
            }

            using var wrongKeyProvider = CreateInlineProvider(tempDir, GenerateBase64MasterKey(), clock);
            var unwrapResult = await wrongKeyProvider.UnwrapKeyAsync(wrapped.KekId, wrapped.WrappedKey);
            Assert.True(unwrapResult.IsFailure);
            Assert.Equal(ErrorKind.Crypto, unwrapResult.Error.Kind);

            var wrapResult = await wrongKeyProvider.WrapKeyAsync(EnvelopeCipher.GenerateDek());
            Assert.True(wrapResult.IsFailure);
            Assert.Equal(ErrorKind.Crypto, wrapResult.Error.Kind);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task UnwrapKeyAsync_UnknownKekTamperedDekOrSubstitutedKekRow_ReturnsCryptoError()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        try
        {
            using var provider = CreateInlineProvider(tempDir, GenerateBase64MasterKey(), clock);
            var missing = await provider.UnwrapKeyAsync("non-existent-kek", new byte[40]);
            Assert.True(missing.IsFailure);
            Assert.Equal(ErrorKind.Crypto, missing.Error!.Kind);

            var wrapped = await provider.WrapKeyAsync(EnvelopeCipher.GenerateDek());
            Assert.True(wrapped.IsSuccess);

            var tamperedDek = wrapped.Value!.WrappedKey.ToArray();
            tamperedDek[^1] ^= 0xAA;
            var tamperedResult = await provider.UnwrapKeyAsync(wrapped.Value.KekId, tamperedDek);
            Assert.True(tamperedResult.IsFailure);
            Assert.Equal(ErrorKind.Crypto, tamperedResult.Error!.Kind);

            // Re-keying the row Id in SQLite must fail AAD authentication ("master-kek:{kekId}").
            var dbPath = Path.Combine(tempDir, ".keys", "keks.db");
            await RenameKekIdInDatabaseAsync(dbPath, wrapped.Value.KekId, "substituted-kek-id");
            var substitutedResult = await provider.UnwrapKeyAsync("substituted-kek-id", wrapped.Value.WrappedKey);
            Assert.True(substitutedResult.IsFailure);
            Assert.Equal(ErrorKind.Crypto, substitutedResult.Error!.Kind);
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
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        try
        {
            using var provider = CreateInlineProvider(tempDir, GenerateBase64MasterKey(), clock);
            var tasks = Enumerable.Range(0, 12).Select(_ => provider.GetActiveKekMetadataAsync()).ToArray();
            var results = await Task.WhenAll(tasks);

            Assert.All(results, r => Assert.True(r.IsSuccess));
            Assert.Single(results.Select(r => r.Value!.KekId).Distinct());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void StartupValidation_RejectsMissingDualInvalidOrWrongLengthMasterKey()
    {
        var tempDir = CreateTempDirectory();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero));
        var emptyFile = Path.Combine(tempDir, "empty.key");
        File.WriteAllText(emptyFile, "   \n");
        try
        {
            Assert.Throws<InvalidOperationException>(() => CreateProviderWithOptions(tempDir, new(), clock));
            Assert.Throws<InvalidOperationException>(() => CreateProviderWithOptions(tempDir, new()
            {
                ["MasterKey"] = GenerateBase64MasterKey(),
                ["MasterKeyFile"] = emptyFile
            }, clock));
            Assert.Throws<FileNotFoundException>(() => CreateFileProvider(tempDir, Path.Combine(tempDir, "missing.key"), clock));
            Assert.Throws<InvalidOperationException>(() => CreateFileProvider(tempDir, emptyFile, clock));

            const string badSecret = "not-valid-base64!!!";
            var badEx = Assert.Throws<InvalidOperationException>(() => CreateInlineProvider(tempDir, badSecret, clock));
            Assert.DoesNotContain(badSecret, badEx.Message, StringComparison.Ordinal);

            var shortKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
            Assert.Throws<InvalidOperationException>(() => CreateInlineProvider(tempDir, shortKey, clock));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void KeyManagementRegistration_ResolvesMasterKeyAdapterViaDI()
    {
        const string typeName = "DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server";
        Assert.Equal(typeof(MasterKeyEncodedKeyProvider), KeyManagementRegistration.ResolveProviderType(typeName));

        var tempDir = CreateTempDirectory();
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["DotVault:Server:KeyManagement:Type"] = typeName,
                    ["DotVault:Server:KeyManagement:Options:Path"] = tempDir,
                    ["DotVault:Server:KeyManagement:Options:MasterKey"] = GenerateBase64MasterKey()
                })
                .Build();

            var services = new ServiceCollection();
            services.AddSingleton(new DotVaultBootstrapContext("Development", tempDir));
            services.Configure<DotVaultServerOptions>(config.GetSection(DotVaultServerOptions.SectionName));
            services.AddDotVaultKeyManagement(config);

            using var sp = services.BuildServiceProvider();
            Assert.IsType<MasterKeyEncodedKeyProvider>(sp.GetRequiredService<IKeyManagementProvider>());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static async Task RenameKekIdInDatabaseAsync(string dbPath, string oldId, string newId)
    {
        var connStr = new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString();
        await using var conn = new SqliteConnection(connStr);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE Keks SET Id = $newId WHERE Id = $oldId;";
        cmd.Parameters.AddWithValue("$newId", newId);
        cmd.Parameters.AddWithValue("$oldId", oldId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static MasterKeyEncodedKeyProvider CreateInlineProvider(
        string baseDir,
        string masterKey,
        TimeProvider clock,
        int lifetimeDays = 90) =>
        CreateProviderWithOptions(baseDir, new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["MasterKey"] = masterKey
        }, clock, lifetimeDays);

    private static MasterKeyEncodedKeyProvider CreateFileProvider(
        string baseDir,
        string keyFilePath,
        TimeProvider clock,
        int lifetimeDays = 90) =>
        CreateProviderWithOptions(baseDir, new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["MasterKeyFile"] = keyFilePath
        }, clock, lifetimeDays);

    private static MasterKeyEncodedKeyProvider CreateProviderWithOptions(
        string baseDir,
        Dictionary<string, string?> extraOptions,
        TimeProvider clock,
        int lifetimeDays = 90)
    {
        extraOptions["Path"] = baseDir;
        var options = Options.Create(new DotVaultServerOptions
        {
            KeyManagement = new KeyManagementOptions
            {
                Type = "DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server",
                KekLifetimeDays = lifetimeDays,
                Options = extraOptions
            }
        });
        return new MasterKeyEncodedKeyProvider(options, new DotVaultBootstrapContext("Development", baseDir), clock);
    }

    private static string GenerateBase64MasterKey() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(EnvelopeCipher.KeySizeBytes));

    private static string CreateTempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dotvault-masterkey-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}

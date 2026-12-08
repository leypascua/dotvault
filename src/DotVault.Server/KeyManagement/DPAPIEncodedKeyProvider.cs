using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace DotVault.KeyManagement;

public sealed class DPAPIEncodedKeyProvider : IKeyManagementProvider, IDisposable
{
    private static readonly byte[] EntropyBytes = Encoding.UTF8.GetBytes("DotVault.DPAPIEncodedKeyProvider.v1");

    private readonly string _connectionString;
    private readonly int _kekLifetimeDays;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _rotationLock = new(1, 1);

    public DPAPIEncodedKeyProvider(
        IOptions<DotVaultServerOptions> serverOptions,
        DotVaultBootstrapContext bootstrapContext,
        TimeProvider timeProvider)
    {
        EnsureWindowsPlatform();
        _timeProvider = timeProvider;
        _kekLifetimeDays = serverOptions.Value.KeyManagement.KekLifetimeDays;
        DatabasePath = ResolveDatabasePath(serverOptions.Value.KeyManagement, bootstrapContext);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = DatabasePath, Pooling = false }.ToString();
        EnsureSchema();
    }

    internal string DatabasePath { get; }

    public async Task<Result<KekMetadata>> GetActiveKekMetadataAsync(CancellationToken ct = default)
    {
        var active = await GetOrCreateActiveKekAsync(ct);
        return Result.Success(new KekMetadata(active.Id, active.CreatedAtUtc, active.ExpiresAtUtc));
    }

    public async Task<Result<WrappedKeyResult>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextDek, CancellationToken ct = default)
    {
        var active = await GetOrCreateActiveKekAsync(ct);
        var rawKek = UnprotectKeyBytes(active.ProtectedKeyBytes);
        try
        {
            var aad = EnvelopeCipher.BuildKekAad(active.Id);
            var wrapped = EnvelopeCipher.EncryptBytes(rawKek, plaintextDek.Span, aad);
            return new WrappedKeyResult(active.Id, wrapped, active.ExpiresAtUtc);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKek);
        }
    }

    public async Task<Result<byte[]>> UnwrapKeyAsync(string kekId, ReadOnlyMemory<byte> wrappedDek, CancellationToken ct = default)
    {
        var kek = await ReadKekByIdAsync(kekId, ct);
        if (kek is null)
            return Error.Crypto("KekNotFound", $"Key encryption key '{kekId}' was not found.");

        var rawKek = UnprotectKeyBytes(kek.ProtectedKeyBytes);
        try
        {
            var aad = EnvelopeCipher.BuildKekAad(kek.Id);
            return EnvelopeCipher.DecryptBytes(rawKek, wrappedDek.Span, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKek);
        }
    }

    public void Dispose() => _rotationLock.Dispose();

    private async Task<StoredKek> GetOrCreateActiveKekAsync(CancellationToken ct)
    {
        var existing = await ReadLatestKekAsync(ct);
        if (existing is not null && existing.ExpiresAtUtc > _timeProvider.GetUtcNow())
            return existing;

        await _rotationLock.WaitAsync(ct);
        try
        {
            existing = await ReadLatestKekAsync(ct);
            if (existing is not null && existing.ExpiresAtUtc > _timeProvider.GetUtcNow())
                return existing;

            return await CreateAndInsertKekAsync(ct);
        }
        finally
        {
            _rotationLock.Release();
        }
    }

    private async Task<StoredKek> CreateAndInsertKekAsync(CancellationToken ct)
    {
        var rawKey = EnvelopeCipher.GenerateDek();
        byte[] protectedBytes;
        try
        {
            protectedBytes = ProtectKeyBytes(rawKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }

        var now = _timeProvider.GetUtcNow().ToUniversalTime();
        var record = new StoredKek(Guid.NewGuid().ToString("N"), protectedBytes, now, now.AddDays(_kekLifetimeDays));
        await InsertKekAsync(record, ct);
        return record;
    }

    private async Task InsertKekAsync(StoredKek kek, CancellationToken ct)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Keks (Id, ProtectedKeyBytes, CreatedAtUtc, ExpiresAtUtc)
            VALUES ($id, $bytes, $created, $expires);
            """;
        cmd.Parameters.AddWithValue("$id", kek.Id);
        cmd.Parameters.AddWithValue("$bytes", kek.ProtectedKeyBytes);
        cmd.Parameters.AddWithValue("$created", kek.CreatedAtUtc.ToUniversalTime().ToString("O"));
        cmd.Parameters.AddWithValue("$expires", kek.ExpiresAtUtc.ToUniversalTime().ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task<StoredKek?> ReadLatestKekAsync(CancellationToken ct)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT Id, ProtectedKeyBytes, CreatedAtUtc, ExpiresAtUtc
            FROM Keks
            ORDER BY CreatedAtUtc DESC
            LIMIT 1;
            """;
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? MapRow(reader) : null;
    }

    private async Task<StoredKek?> ReadKekByIdAsync(string kekId, CancellationToken ct)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT Id, ProtectedKeyBytes, CreatedAtUtc, ExpiresAtUtc
            FROM Keks
            WHERE Id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", kekId);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? MapRow(reader) : null;
    }

    private void EnsureSchema()
    {
        var keysDir = Path.GetDirectoryName(DatabasePath)!;
        Directory.CreateDirectory(keysDir);

        using var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS Keks (
                Id TEXT PRIMARY KEY,
                ProtectedKeyBytes BLOB NOT NULL,
                CreatedAtUtc TEXT NOT NULL,
                ExpiresAtUtc TEXT NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    private static string ResolveDatabasePath(KeyManagementOptions options, DotVaultBootstrapContext bootstrapContext)
    {
        options.Options.TryGetValue("Path", out var configuredPath);
        var basePath = !string.IsNullOrWhiteSpace(configuredPath)
            ? configuredPath.Trim()
            : !string.IsNullOrWhiteSpace(bootstrapContext.ConfigurationDirectory)
                ? bootstrapContext.ConfigurationDirectory
                : AppContext.BaseDirectory;

        return Path.Combine(Path.GetFullPath(basePath), ".keys", "keks.db");
    }

    private static StoredKek MapRow(SqliteDataReader reader) => new(
        reader.GetString(0),
        (byte[])reader.GetValue(1),
        DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
        DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));

    private static void EnsureWindowsPlatform()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException(
                "DPAPIEncodedKeyProvider requires Windows DPAPI. Configure a compatible IKeyManagementProvider for this OS.");
    }

    private static byte[] ProtectKeyBytes(byte[] rawKey)
    {
        EnsureWindowsPlatform();
        return OperatingSystem.IsWindows()
            ? ProtectedData.Protect(rawKey, EntropyBytes, DataProtectionScope.LocalMachine)
            : throw new PlatformNotSupportedException();
    }

    private static byte[] UnprotectKeyBytes(byte[] protectedBytes)
    {
        EnsureWindowsPlatform();
        return OperatingSystem.IsWindows()
            ? ProtectedData.Unprotect(protectedBytes, EntropyBytes, DataProtectionScope.LocalMachine)
            : throw new PlatformNotSupportedException();
    }

    private sealed record StoredKek(
        string Id,
        byte[] ProtectedKeyBytes,
        DateTimeOffset CreatedAtUtc,
        DateTimeOffset ExpiresAtUtc);
}

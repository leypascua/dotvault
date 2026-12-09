using System.Globalization;
using System.Security.Cryptography;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using Microsoft.Data.Sqlite;

namespace DotVault.KeyManagement;

internal sealed record StoredKek(
    string Id,
    byte[] ProtectedKeyBytes,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc);

internal sealed class SqliteKekStore : IDisposable
{
    private readonly string _connectionString;
    private readonly int _kekLifetimeDays;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _rotationLock = new(1, 1);

    public SqliteKekStore(
        KeyManagementOptions options,
        DotVaultBootstrapContext bootstrapContext,
        TimeProvider timeProvider)
    {
        _timeProvider = timeProvider;
        _kekLifetimeDays = options.KekLifetimeDays;
        DatabasePath = ResolveDatabasePath(options, bootstrapContext);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = DatabasePath, Pooling = false }.ToString();
        EnsureSchema();
    }

    internal string DatabasePath { get; }

    public async Task<StoredKek> GetOrCreateActiveAsync(
        Func<string, byte[], byte[]> protectKey,
        CancellationToken ct)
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

            return await CreateAndInsertKekAsync(protectKey, ct);
        }
        finally
        {
            _rotationLock.Release();
        }
    }

    public async Task<StoredKek?> ReadByIdAsync(string kekId, CancellationToken ct)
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

    public void Dispose() => _rotationLock.Dispose();

    private async Task<StoredKek> CreateAndInsertKekAsync(
        Func<string, byte[], byte[]> protectKey,
        CancellationToken ct)
    {
        var kekId = Guid.NewGuid().ToString("N");
        var rawKey = EnvelopeCipher.GenerateDek();
        byte[] protectedBytes;
        try
        {
            protectedBytes = protectKey(kekId, rawKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }

        var now = _timeProvider.GetUtcNow().ToUniversalTime();
        var record = new StoredKek(kekId, protectedBytes, now, now.AddDays(_kekLifetimeDays));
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
}

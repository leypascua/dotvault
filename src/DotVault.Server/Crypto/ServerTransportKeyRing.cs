using System.Security.Cryptography;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Crypto;

public sealed class ServerTransportKeyRing : IDisposable
{
    private const int KeySizeBits = 2048;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _rotationInterval;
    private readonly TimeSpan _gracePeriod;
    private readonly Lock _sync = new();
    private KeyEntry? _active;
    private KeyEntry? _previous;
    private bool _disposed;

    public ServerTransportKeyRing(IOptions<DotVaultServerOptions> options, TimeProvider clock)
        : this(
            TimeSpan.FromHours(options.Value.TransportEncryption.KeyRotationHours),
            TimeSpan.FromMinutes(options.Value.TransportEncryption.KeyGraceMinutes),
            clock)
    {
    }

    public ServerTransportKeyRing(TimeSpan rotationInterval, TimeSpan gracePeriod, TimeProvider clock)
    {
        _rotationInterval = rotationInterval;
        _gracePeriod = gracePeriod;
        _clock = clock;
    }

    public TransportKeyResponse GetActivePublicKey()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var active = EnsureActiveKeyLocked(_clock.GetUtcNow().ToUniversalTime());
            return new TransportKeyResponse(
                WireTransportConstants.FormatVersion,
                WireTransportConstants.Algorithm,
                active.KeyId,
                active.ExpiresAtUtc,
                active.PublicJwk);
        }
    }

    public Result<byte[]> DecryptForKeyId(string? keyId, EncryptedWireEnvelope envelope, ReadOnlySpan<byte> aad)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            return Error.Validation("MissingTransportKeyId", "Encrypted wire request must include 'kid'.");

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _clock.GetUtcNow().ToUniversalTime();
            EnsureActiveKeyLocked(now);
            var key = FindUsableKeyLocked(keyId.Trim(), now);
            return key is null
                ? Error.Conflict("UnknownTransportKey", "Transport key is unknown or expired. Refresh /api/v1/transport-key and retry.")
                : WirePayloadCipher.DecryptBytes(key.Rsa, envelope, aad);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;
            _active?.Rsa.Dispose();
            _previous?.Rsa.Dispose();
            _active = null;
            _previous = null;
        }
    }

    private KeyEntry EnsureActiveKeyLocked(DateTimeOffset now)
    {
        if (_active is not null && now < _active.ExpiresAtUtc)
        {
            EvictExpiredPreviousLocked(now);
            return _active;
        }

        RotateKeyLocked(now);
        return _active!;
    }

    private void RotateKeyLocked(DateTimeOffset now)
    {
        _previous?.Rsa.Dispose();
        _previous = _active is not null ? _active with { RetireAtUtc = now + _gracePeriod } : null;
        _active = CreateKeyEntry(now);
        EvictExpiredPreviousLocked(now);
    }

    private void EvictExpiredPreviousLocked(DateTimeOffset now)
    {
        if (_previous is null || now < _previous.RetireAtUtc)
            return;

        _previous.Rsa.Dispose();
        _previous = null;
    }

    private KeyEntry? FindUsableKeyLocked(string keyId, DateTimeOffset now)
    {
        if (_active is not null && string.Equals(_active.KeyId, keyId, StringComparison.Ordinal))
            return _active;

        if (_previous is not null &&
            now < _previous.RetireAtUtc &&
            string.Equals(_previous.KeyId, keyId, StringComparison.Ordinal))
            return _previous;

        return null;
    }

    private KeyEntry CreateKeyEntry(DateTimeOffset now)
    {
        var rsa = RSA.Create(KeySizeBits);
        var keyId = $"tk_{now:yyyyMMddHHmmss}_{Guid.NewGuid():N}";
        var jwk = WirePayloadCipher.ExportPublicJwk(rsa);
        return new KeyEntry(keyId, rsa, jwk, now + _rotationInterval, now + _rotationInterval + _gracePeriod);
    }

    private sealed record KeyEntry(
        string KeyId,
        RSA Rsa,
        RsaJwk PublicJwk,
        DateTimeOffset ExpiresAtUtc,
        DateTimeOffset RetireAtUtc);
}

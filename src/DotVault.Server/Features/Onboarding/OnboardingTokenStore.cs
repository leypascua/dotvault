using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;

namespace DotVault.Server.Features.Onboarding;

public sealed record TokenVerificationOutcome(bool IsSuccess, Error? Error, int? RetryAfterSeconds = null)
{
    public static TokenVerificationOutcome Ok() => new(true, null);
    public static TokenVerificationOutcome Fail(Error error, int? retryAfterSeconds = null) => new(false, error, retryAfterSeconds);
}

public sealed class OnboardingTokenStore
{
    public const string TokenHeaderName = "X-DotVault-Setup-Token";
    public const string TokenEnvVarName = ServerEnvVars.OnboardingToken;
    public const string TokenFileName = ".onboarding-token";
    public const int MinEnvTokenLength = 16;
    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    private const int StateIdle = 0;
    private const int StateCompleting = 1;
    private const int StateCompleted = 2;

    private readonly TimeProvider _clock;
    private readonly ConcurrentDictionary<string, LockoutEntry> _lockouts = new(StringComparer.Ordinal);
    private byte[] _expectedHash;
    private int _completionState = StateIdle;

    public OnboardingTokenStore(
        string configurationDirectory,
        TimeProvider clock,
        IReadOnlyDictionary<string, string>? processEnvironment = null)
    {
        _clock = clock;
        var env = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        (TokenSource, TokenFilePath, _expectedHash) = InitializeToken(configurationDirectory, env);
    }

    public string TokenSource { get; }
    public string? TokenFilePath { get; }
    public bool IsCompleted => Volatile.Read(ref _completionState) == StateCompleted;

    public TokenVerificationOutcome Verify(string? providedToken, IPAddress? remoteIp)
    {
        if (IsCompleted)
            return TokenVerificationOutcome.Fail(
                Error.Conflict("OnboardingAlreadyCompleted", "DotVault onboarding has already completed."));

        var ipKey = NormalizeIpKey(remoteIp);
        if (TryGetActiveLockout(ipKey, out var remainingSeconds))
            return TokenVerificationOutcome.Fail(
                Error.TooManyRequests("OnboardingLockedOut", "Too many invalid setup token attempts. Try again later."),
                remainingSeconds);

        var trimmed = providedToken?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return TokenVerificationOutcome.Fail(
                Error.Unauthorized("OnboardingTokenRequired", $"Header '{TokenHeaderName}' is required."));

        return VerifyHash(trimmed, ipKey);
    }

    public Result TryBeginCompletion()
    {
        var previous = Interlocked.CompareExchange(ref _completionState, StateCompleting, StateIdle);
        if (previous == StateIdle)
            return Result.Success();

        return previous == StateCompleted
            ? Error.Conflict("OnboardingAlreadyCompleted", "DotVault onboarding has already completed.")
            : Error.Conflict("OnboardingInProgress", "DotVault onboarding initialization is already in progress.");
    }

    public void RevertCompletion() =>
        Interlocked.CompareExchange(ref _completionState, StateIdle, StateCompleting);

    public void MarkCompleted()
    {
        Volatile.Write(ref _completionState, StateCompleted);
        CryptographicOperations.ZeroMemory(_expectedHash);
        if (TokenFilePath is not null)
            RestrictedFileWriter.TryDeleteFile(TokenFilePath);
    }

    public static void CleanupStaleTokenFile(string configurationDirectory) =>
        RestrictedFileWriter.TryDeleteFile(Path.Combine(configurationDirectory, TokenFileName));

    private static (string Source, string? FilePath, byte[] Hash) InitializeToken(
        string configurationDirectory,
        IReadOnlyDictionary<string, string> env)
    {
        if (env.TryGetValue(TokenEnvVarName, out var envToken) && !string.IsNullOrWhiteSpace(envToken))
            return InitializeFromEnvironment(envToken.Trim());

        var token = RandomNumberGenerator.GetHexString(64, lowercase: true);
        var filePath = Path.Combine(configurationDirectory, TokenFileName);
        RestrictedFileWriter.WriteAllText(filePath, token + Environment.NewLine, overwrite: true);
        return ("File", filePath, ComputeHash(token));
    }

    private static (string Source, string? FilePath, byte[] Hash) InitializeFromEnvironment(string envToken)
    {
        if (envToken.Length < MinEnvTokenLength)
            throw new InvalidOperationException(
                $"{TokenEnvVarName} must be at least {MinEnvTokenLength} characters long.");

        return ("Environment", null, ComputeHash(envToken));
    }

    private TokenVerificationOutcome VerifyHash(string candidate, string ipKey)
    {
        var candidateHash = ComputeHash(candidate);
        if (CryptographicOperations.FixedTimeEquals(candidateHash, _expectedHash))
        {
            _lockouts.TryRemove(ipKey, out _);
            return TokenVerificationOutcome.Ok();
        }

        RecordFailedAttempt(ipKey);
        return TokenVerificationOutcome.Fail(
            Error.Unauthorized("OnboardingTokenInvalid", "The provided setup token is invalid."));
    }

    private bool TryGetActiveLockout(string ipKey, out int remainingSeconds)
    {
        remainingSeconds = 0;
        if (!_lockouts.TryGetValue(ipKey, out var entry) || entry.LockedUntilUtc is null)
            return false;

        var remaining = entry.LockedUntilUtc.Value - _clock.GetUtcNow();
        if (remaining > TimeSpan.Zero)
        {
            remainingSeconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
            return true;
        }

        _lockouts.TryRemove(ipKey, out _);
        return false;
    }

    private void RecordFailedAttempt(string ipKey)
    {
        var now = _clock.GetUtcNow();
        _lockouts.AddOrUpdate(
            ipKey,
            _ => new LockoutEntry(1, null),
            (_, current) =>
            {
                var nextCount = current.FailedAttempts + 1;
                var lockUntil = nextCount >= MaxFailedAttempts ? now.Add(LockoutDuration) : (DateTimeOffset?)null;
                return new LockoutEntry(nextCount, lockUntil);
            });
    }

    private static byte[] ComputeHash(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    private static string NormalizeIpKey(IPAddress? remoteIp) =>
        remoteIp is null ? "unknown" : IpAllowlistMatcher.NormalizeIp(remoteIp).ToString();

    private sealed record LockoutEntry(int FailedAttempts, DateTimeOffset? LockedUntilUtc);
}

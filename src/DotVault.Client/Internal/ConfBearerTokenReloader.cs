namespace DotVault.Client.Internal;

internal sealed class ConfBearerTokenReloader
{
    private readonly string _confPath;
    private readonly string _context;
    private readonly string _environment;
    private readonly Func<string, string?> _envReader;
    private readonly object _sync = new();

    private string _currentToken;
    private DateTime _lastWriteUtc;

    public ConfBearerTokenReloader(
        string confPath,
        string context,
        string environment,
        string initialToken,
        Func<string, string?> envReader)
    {
        _confPath = confPath;
        _context = context;
        _environment = environment;
        _currentToken = initialToken;
        _envReader = envReader;
        _lastWriteUtc = SafeGetLastWriteUtc(confPath);
    }

    public string GetToken()
    {
        lock (_sync)
        {
            var currentWriteUtc = SafeGetLastWriteUtc(_confPath);
            if (currentWriteUtc != DateTime.MinValue && currentWriteUtc != _lastWriteUtc)
                ReloadLocked(currentWriteUtc);

            return _currentToken;
        }
    }

    public string ForceReload(string rejectedToken)
    {
        lock (_sync)
        {
            var currentWriteUtc = SafeGetLastWriteUtc(_confPath);
            ReloadLocked(currentWriteUtc);
            return _currentToken;
        }
    }

    private void ReloadLocked(DateTime observedWriteUtc)
    {
        var values = EnvConfFileLoader.Load(_confPath, _context, _environment, _envReader).GetValueOrThrow();
        if (!values.TryGetValue("AUTH_BEARER_TOKEN", out var raw) || string.IsNullOrWhiteSpace(raw))
            throw new DotVaultException(
                $"Configuration file '{_confPath}' does not contain AUTH_BEARER_TOKEN.",
                "InvalidAuthConfFile");

        _currentToken = raw.Trim();
        _lastWriteUtc = observedWriteUtc;
    }

    private static DateTime SafeGetLastWriteUtc(string path)
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue;
        }
        catch (IOException)
        {
            return DateTime.MinValue;
        }
    }
}

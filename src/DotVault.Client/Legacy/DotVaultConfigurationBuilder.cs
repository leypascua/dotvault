#if NETFRAMEWORK
using System.Collections.Specialized;
using System.Configuration;
using DotVault.Client.Internal;
using DotVault.Client.Legacy;
using DotVault.Client.Secrets;

namespace DotVault.Client;

public class DotVaultConfigurationBuilder : ConfigurationBuilder
{
    private string _context = string.Empty;
    private string? _environment;
    private string _path = "/";
    private string? _endpointUrl;
    private bool _optional;

    internal Func<string, string?>? EnvironmentReaderOverride { get; set; }

    internal Func<DotVaultClient>? ClientFactoryOverride { get; set; }

    public override void Initialize(string name, NameValueCollection config)
    {
        base.Initialize(name, config);
        if (config is null)
            throw new DotVaultException("ConfigurationBuilder attributes are required.", "InvalidConfiguration");

        _context = ReadRequiredAttribute(config, "context");
        _environment = TrimOrNull(config["environment"]);
        _path = ClientInputNormalizer.NormalizePath(config["path"], defaultToRoot: true).GetValueOrThrow();
        _endpointUrl = TrimOrNull(config["endpointUrl"]);
        _optional = ParseOptionalFlag(config["optional"]);
    }

    public override ConfigurationSection ProcessConfigurationSection(ConfigurationSection configSection)
    {
        if (configSection is not AppSettingsSection && configSection is not ConnectionStringsSection)
            return configSection;

        var secrets = FetchPathSecretsSafe();
        if (secrets is null)
            return configSection;

        var lookup = BuildSecretLookup(secrets);
        if (configSection is AppSettingsSection appSettings)
            ProcessAppSettings(appSettings, lookup);
        else if (configSection is ConnectionStringsSection connectionStrings)
            ProcessConnectionStrings(connectionStrings, lookup);

        return configSection;
    }

    private IReadOnlyList<DotVaultSecret>? FetchPathSecretsSafe()
    {
        try
        {
            return Task.Run(FetchPathSecretsAsync).GetAwaiter().GetResult();
        }
        catch (DotVaultException) when (_optional)
        {
            return null;
        }
    }

    private async Task<IReadOnlyList<DotVaultSecret>> FetchPathSecretsAsync()
    {
        var client = ClientFactoryOverride is not null
            ? ClientFactoryOverride()
            : SharedClientRegistry.GetOrCreate(_context, _environment, _endpointUrl, EnvironmentReaderOverride);

        var options = new ListSecretsOptions
        {
            Context = _context,
            Environment = _environment,
            SecretPath = _path
        };

        return await client.Secrets().ListAsync(options, CancellationToken.None).ConfigureAwait(false);
    }

    private void ProcessAppSettings(AppSettingsSection section, SecretLookup lookup)
    {
        foreach (KeyValueConfigurationElement item in section.Settings)
        {
            if (!PlaceholderExpander.ContainsPlaceholder(item.Value))
                continue;

            var expanded = ExpandOrThrow(item.Value, lookup);
            item.Value = expanded;
        }
    }

    private void ProcessConnectionStrings(ConnectionStringsSection section, SecretLookup lookup)
    {
        foreach (ConnectionStringSettings item in section.ConnectionStrings)
        {
            if (PlaceholderExpander.ContainsPlaceholder(item.ConnectionString))
            {
                item.ConnectionString = ExpandOrThrow(item.ConnectionString, lookup);
                continue;
            }

            var (found, value) = lookup.TryGet(item.Name);
            if (found && value is not null)
                item.ConnectionString = value;
        }
    }

    private string ExpandOrThrow(string rawValue, SecretLookup lookup)
    {
        var result = PlaceholderExpander.Expand(rawValue, lookup.TryGet, allowMissing: _optional);
        if (result.IsSuccess)
            return result.Value.ExpandedValue;

        var envLabel = string.IsNullOrWhiteSpace(_environment) ? "<default>" : _environment;
        throw new DotVaultException(
            $"DotVaultConfigurationBuilder ({_context}/{envLabel}{_path}): {result.Error.Message}",
            result.Error.Code);
    }

    private static SecretLookup BuildSecretLookup(IReadOnlyList<DotVaultSecret> secrets)
    {
        var exact = new Dictionary<string, string>(StringComparer.Ordinal);
        var ignoreCase = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var secret in secrets)
        {
            exact[secret.Key] = secret.Value;
            if (!ignoreCase.ContainsKey(secret.Key))
                ignoreCase[secret.Key] = secret.Value;
        }

        return new SecretLookup(exact, ignoreCase);
    }

    private static string ReadRequiredAttribute(NameValueCollection config, string key)
    {
        var value = TrimOrNull(config[key]);
        if (value is null)
            throw new DotVaultException($"DotVaultConfigurationBuilder requires the '{key}' attribute.", "InvalidConfiguration");

        return ClientInputNormalizer.NormalizeContextName(value).GetValueOrThrow().Value;
    }

    private static bool ParseOptionalFlag(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        if (bool.TryParse(raw!.Trim(), out var parsed))
            return parsed;

        throw new DotVaultException($"Invalid boolean value '{raw}' for DotVaultConfigurationBuilder 'optional' attribute.", "InvalidConfiguration");
    }

    private static string? TrimOrNull(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }

    private sealed class SecretLookup(
        Dictionary<string, string> exact,
        Dictionary<string, string> ignoreCase)
    {
        public (bool Found, string? Value) TryGet(string key)
        {
            if (exact.TryGetValue(key, out var exactVal))
                return (true, exactVal);

            return ignoreCase.TryGetValue(key, out var ciVal) ? (true, ciVal) : (false, null);
        }
    }
}
#endif

using System.Text.Json;
using DotVault.Cli.Common;

namespace DotVault.Cli.Configuration;

public sealed class CliProfileStore
{
    public const string ConfigDirEnvVar = "DOTVAULT_CLI_CONFIG_DIR";
    public const string ProfilesFileName = "profiles.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private readonly string _configDir;

    public CliProfileStore(string? configDir = null, Func<string, string?>? getEnv = null)
    {
        _configDir = ResolveConfigDirectory(configDir, getEnv ?? Environment.GetEnvironmentVariable);
    }

    public string ProfilesFilePath => Path.Combine(_configDir, ProfilesFileName);

    public Result<CliProfileStoreData> Load()
    {
        if (!File.Exists(ProfilesFilePath))
            return new CliProfileStoreData();

        try
        {
            var json = File.ReadAllText(ProfilesFilePath);
            var data = JsonSerializer.Deserialize<CliProfileStoreData>(json, JsonOptions);
            return NormalizeLoadedStore(data);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return CliError.Configuration("ProfileStoreReadFailed",
                $"Failed to read CLI profiles from '{ProfilesFilePath}': {ex.Message}");
        }
    }

    public Result Save(CliProfileStoreData data)
    {
        try
        {
            var json = JsonSerializer.Serialize(data, JsonOptions) + Environment.NewLine;
            RestrictedFileStore.WriteAllText(ProfilesFilePath, json, overwrite: true);
            return Result.Success();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("ProfileStoreWriteFailed",
                $"Failed to write CLI profiles to '{ProfilesFilePath}': {ex.Message}");
        }
    }

    private static CliProfileStoreData NormalizeLoadedStore(CliProfileStoreData? data)
    {
        var normalized = new CliProfileStoreData
        {
            Version = data?.Version ?? 1,
            DefaultProfile = string.IsNullOrWhiteSpace(data?.DefaultProfile) ? null : data!.DefaultProfile.Trim()
        };

        if (data?.Profiles is null)
            return normalized;

        foreach (var (name, entry) in data.Profiles)
            normalized.Profiles[name.Trim()] = entry;

        return normalized;
    }

    private static string ResolveConfigDirectory(string? explicitDir, Func<string, string?> getEnv)
    {
        if (!string.IsNullOrWhiteSpace(explicitDir))
            return Path.GetFullPath(explicitDir.Trim());

        var fromEnv = getEnv(ConfigDirEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(fromEnv))
            return Path.GetFullPath(fromEnv);

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var baseDir = string.IsNullOrWhiteSpace(home) ? AppContext.BaseDirectory : home;
        return Path.Combine(baseDir, ".dotvault");
    }
}

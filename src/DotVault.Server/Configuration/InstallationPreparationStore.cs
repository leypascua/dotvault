using System.Text;
using System.Text.Json;

namespace DotVault.Server.Configuration;

public sealed record InstallationPreparationDefaults(
    string? OAuthMetadataAddress,
    string? OAuthIssuer,
    bool? OAuthRequireHttpsMetadata,
    string? KmsPath,
    string? PathBase,
    bool? ForwardedHeadersEnabled,
    string? AuthMode = null,
    string? AuthRequestHeader = null);

public sealed record InstallationPreparationMarker(
    int SchemaVersion,
    string EnvironmentName,
    string DatabaseProvider,
    DateTimeOffset PreparedAtUtc,
    IReadOnlyList<string> AppliedMigrations,
    InstallationPreparationDefaults? Defaults);

public static class InstallationPreparationStore
{
    public const int CurrentSchemaVersion = 1;
    public const string MarkerFileName = ".dotvault-prepared.json";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    public static string GetMarkerPath(string configDirectory) =>
        Path.Combine(Path.GetFullPath(configDirectory), MarkerFileName);

    public static void Write(string configDirectory, InstallationPreparationMarker marker)
    {
        var targetPath = GetMarkerPath(configDirectory);
        var directory = Path.GetDirectoryName(targetPath)!;
        Directory.CreateDirectory(directory);

        // Inherit the hardened configDirectory NTFS ACLs (never current-user-only DACL)
        // because 'install' runs as DevOps while Onboarding runs as IIS AppPool.
        // Marker intentionally contains zero secrets.
        var tempPath = Path.Combine(directory, $".{MarkerFileName}.{Guid.NewGuid():N}.tmp");
        try
        {
            var json = JsonSerializer.Serialize(marker, JsonOptions);
            File.WriteAllText(tempPath, json + Environment.NewLine, Utf8NoBom);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            RestrictedFileWriter.TryDeleteFile(tempPath);
            throw;
        }
    }

    public static InstallationPreparationMarker? TryReadForEnvironment(string configDirectory, string environmentName)
    {
        var path = GetMarkerPath(configDirectory);
        if (!File.Exists(path))
            return null;

        try
        {
            var marker = JsonSerializer.Deserialize<InstallationPreparationMarker>(File.ReadAllText(path, Utf8NoBom), JsonOptions);
            return IsValidForEnvironment(marker, environmentName) ? marker : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    public static void TryDelete(string configDirectory) =>
        RestrictedFileWriter.TryDeleteFile(GetMarkerPath(configDirectory));

    private static bool IsValidForEnvironment(InstallationPreparationMarker? marker, string environmentName) =>
        marker is not null
        && marker.SchemaVersion == CurrentSchemaVersion
        && string.Equals(marker.EnvironmentName, environmentName, StringComparison.OrdinalIgnoreCase)
        && !string.IsNullOrWhiteSpace(marker.DatabaseProvider);
}

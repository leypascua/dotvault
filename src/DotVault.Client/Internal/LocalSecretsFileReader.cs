using System.Net;
using System.Text.Json;

namespace DotVault.Client.Internal;

internal sealed record LocalSecretsDocument(
    string? Context,
    DateTimeOffset LastWriteUtc,
    IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> SecretsByPath);

internal static class LocalSecretsFileReader
{
    public static ClientResult<LocalSecretsDocument> Load(string filePath, string? expectedContext)
    {
        var resolvedPath = ResolveFilePath(filePath);
        if (resolvedPath is null)
            return new ClientError(
                "LocalSecretsFileNotFound",
                $"Local secrets file was not found at '{filePath}'.");

        var rawJson = ReadFileText(resolvedPath);
        if (rawJson.IsFailure)
            return rawJson.Error;

        var parsed = ParseJson(rawJson.Value, resolvedPath, expectedContext);
        return parsed;
    }

    private static string? ResolveFilePath(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return null;

        if (File.Exists(filePath))
            return Path.GetFullPath(filePath);

        if (!Path.IsPathRooted(filePath))
        {
            var baseRelative = Path.Combine(AppContext.BaseDirectory, filePath);
            if (File.Exists(baseRelative))
                return Path.GetFullPath(baseRelative);
        }

        return null;
    }

    private static ClientResult<string> ReadFileText(string fullPath)
    {
        try
        {
            return File.ReadAllText(fullPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ClientError(
                "InvalidLocalSecretsFile",
                $"Failed to read local secrets file '{fullPath}'.",
                Cause: ex);
        }
    }

    private static ClientResult<LocalSecretsDocument> ParseJson(
        string rawJson,
        string fullPath,
        string? expectedContext)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return InvalidFileError(fullPath, "Root JSON element must be an object.");

            var fileContext = ReadOptionalContext(doc.RootElement);
            var contextCheck = ValidateContextMatch(fileContext, expectedContext);
            if (contextCheck.IsFailure)
                return contextCheck.Error;

            return ExtractSecrets(doc.RootElement, fileContext, fullPath);
        }
        catch (JsonException ex)
        {
            return new ClientError(
                "InvalidLocalSecretsFile",
                $"Local secrets file '{fullPath}' contains invalid JSON.",
                Cause: ex);
        }
    }

    private static string? ReadOptionalContext(JsonElement root)
    {
        foreach (var prop in root.EnumerateObject())
        {
            if (string.Equals(prop.Name, "context", StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.String)
                return prop.Value.GetString()?.Trim();
        }

        return null;
    }

    private static ClientResult<bool> ValidateContextMatch(string? fileContext, string? expectedContext)
    {
        if (string.IsNullOrWhiteSpace(fileContext) || string.IsNullOrWhiteSpace(expectedContext))
            return true;

        if (!string.Equals(fileContext!.Trim(), expectedContext!.Trim(), StringComparison.OrdinalIgnoreCase))
            return new ClientError(
                "LocalSecretsContextMismatch",
                $"Local secrets file context '{fileContext}' does not match requested context '{expectedContext}'.");

        return true;
    }

    private static ClientResult<LocalSecretsDocument> ExtractSecrets(
        JsonElement root,
        string? fileContext,
        string fullPath)
    {
        if (!TryGetPropertyIgnoreCase(root, "secrets", out var secretsEl) || secretsEl.ValueKind != JsonValueKind.Object)
            return InvalidFileError(fullPath, "Missing required 'secrets' object.");

        var byPath = new Dictionary<string, IReadOnlyDictionary<string, string>>(StringComparer.Ordinal);
        foreach (var pathProp in secretsEl.EnumerateObject())
        {
            var entry = ParsePathSecrets(pathProp, fullPath);
            if (entry.IsFailure)
                return entry.Error;

            MergePathSecrets(byPath, entry.Value.Path, entry.Value.Items);
        }

        var lastWrite = new DateTimeOffset(File.GetLastWriteTimeUtc(fullPath), TimeSpan.Zero);
        return new LocalSecretsDocument(fileContext, lastWrite, byPath);
    }

    private static ClientResult<(string Path, Dictionary<string, string> Items)> ParsePathSecrets(
        JsonProperty pathProp,
        string fullPath)
    {
        var normPath = ClientInputNormalizer.NormalizePath(pathProp.Name, defaultToRoot: true);
        if (normPath.IsFailure)
            return InvalidFileError(fullPath, $"Invalid path '{pathProp.Name}'.");

        if (pathProp.Value.ValueKind != JsonValueKind.Object)
            return InvalidFileError(fullPath, $"Path '{pathProp.Name}' must map to a JSON object of key/value pairs.");

        var items = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in pathProp.Value.EnumerateObject())
        {
            if (kv.Value.ValueKind != JsonValueKind.String)
                return InvalidFileError(fullPath, $"Secret '{kv.Name}' under '{normPath.Value}' must be a string.");

            items[kv.Name] = kv.Value.GetString() ?? string.Empty;
        }

        return (normPath.Value, items);
    }

    private static void MergePathSecrets(
        Dictionary<string, IReadOnlyDictionary<string, string>> byPath,
        string path,
        Dictionary<string, string> items)
    {
        if (!byPath.TryGetValue(path, out var existing))
        {
            byPath[path] = items;
            return;
        }

        var merged = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in existing)
            merged[kv.Key] = kv.Value;
        foreach (var kv in items)
            merged[kv.Key] = kv.Value;

        byPath[path] = merged;
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement element, string name, out JsonElement value)
    {
        foreach (var prop in element.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static ClientError InvalidFileError(string fullPath, string reason) =>
        new("InvalidLocalSecretsFile", $"Local secrets file '{fullPath}' is invalid: {reason}", HttpStatusCode.BadRequest);
}

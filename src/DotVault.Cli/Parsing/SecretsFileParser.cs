using System.Text.Json;
using DotVault.Cli.Common;

namespace DotVault.Cli.Parsing;

public sealed record ParsedSecretsPush(
    string Context,
    string Environment,
    Dictionary<string, Dictionary<string, string>> SecretsByPath,
    int TotalEntries);

public static class SecretsFileParser
{
    public static Result<ParsedSecretsPush> Parse(
        string filePath,
        string? explicitContext,
        string? explicitEnvironment,
        string? format,
        string? envFilePathPrefix)
    {
        var fullPath = Path.GetFullPath(filePath);
        if (!File.Exists(fullPath))
            return CliError.Io("FileNotFound", $"Secrets file not found: '{fullPath}'.");

        var resolvedFormat = ResolveFormat(fullPath, format);
        if (resolvedFormat.IsFailure)
            return resolvedFormat.Error;

        return resolvedFormat.Value == "env"
            ? ParseDotEnvSecrets(fullPath, explicitContext, explicitEnvironment, envFilePathPrefix)
            : ParseJsonSecrets(fullPath, explicitContext, explicitEnvironment);
    }

    private static Result<string> ResolveFormat(string fullPath, string? format)
    {
        var raw = string.IsNullOrWhiteSpace(format) ? "auto" : format.Trim().ToLowerInvariant();
        if (raw is "json" or "env")
            return raw;

        if (raw != "auto")
            return CliError.Validation("InvalidFormat", $"Unsupported --format '{format}'. Use 'auto', 'json', or 'env'.");

        var fileName = Path.GetFileName(fullPath);
        if (fileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            return "json";

        if (fileName.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) ||
            fileName.EndsWith(".env", StringComparison.OrdinalIgnoreCase))
            return "env";

        return DetectByFirstNonWhitespaceChar(fullPath);
    }

    private static Result<string> DetectByFirstNonWhitespaceChar(string fullPath)
    {
        try
        {
            var text = File.ReadAllText(fullPath).TrimStart();
            return text.StartsWith('{') ? "json" : "env";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("FileReadFailed", $"Failed to read '{fullPath}': {ex.Message}");
        }
    }

    private static Result<ParsedSecretsPush> ParseDotEnvSecrets(
        string fullPath,
        string? explicitContext,
        string? explicitEnvironment,
        string? rawPath)
    {
        var context = CliInputNormalizer.NormalizeContextName(explicitContext);
        if (context.IsFailure)
            return CliError.Validation("MissingContext", "Option --context is required when pushing a .env file.");

        var env = CliInputNormalizer.NormalizeEnvironment(explicitEnvironment);
        if (env.IsFailure)
            return CliError.Validation("MissingEnvironment", "Option --env is required when pushing a .env file.");

        var normPath = CliInputNormalizer.NormalizePath(rawPath, defaultToRoot: true);
        if (normPath.IsFailure)
            return normPath.Error;

        var parsed = DotEnvParser.ParseFile(fullPath);
        if (parsed.IsFailure)
            return parsed.Error;

        return BuildDotEnvPayload(context.Value, env.Value, normPath.Value, parsed.Value);
    }

    private static Result<ParsedSecretsPush> BuildDotEnvPayload(
        string context,
        string environment,
        string path,
        Dictionary<string, string> entries)
    {
        if (entries.Count == 0)
            return CliError.Validation("EmptySecretsFile", "Secrets file contains no key/value entries.");

        var validated = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (rawKey, value) in entries)
        {
            var key = CliInputNormalizer.NormalizeKey(rawKey);
            if (key.IsFailure)
                return key.Error;

            validated[key.Value] = value;
        }

        var grouped = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal) { [path] = validated };
        return new ParsedSecretsPush(context, environment, grouped, validated.Count);
    }

    private static Result<ParsedSecretsPush> ParseJsonSecrets(
        string fullPath,
        string? explicitContext,
        string? explicitEnvironment)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(fullPath));
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return CliError.Validation("InvalidSecretsJson", "Secrets JSON root must be an object.");

            return ExtractJsonPayload(doc.RootElement, explicitContext, explicitEnvironment);
        }
        catch (JsonException ex)
        {
            return CliError.Validation("InvalidSecretsJson", $"Invalid JSON in '{fullPath}': {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("FileReadFailed", $"Failed to read '{fullPath}': {ex.Message}");
        }
    }

    private static Result<ParsedSecretsPush> ExtractJsonPayload(
        JsonElement root,
        string? explicitContext,
        string? explicitEnvironment)
    {
        var context = ResolveMetadataField(explicitContext, ReadOptionalString(root, "context"), "context", CliInputNormalizer.NormalizeContextName);
        if (context.IsFailure)
            return context.Error;

        var env = ResolveMetadataField(explicitEnvironment, ReadOptionalString(root, "environment"), "environment", CliInputNormalizer.NormalizeEnvironment);
        if (env.IsFailure)
            return env.Error;

        if (!TryGetPropertyIgnoreCase(root, "secrets", out var secretsEl) || secretsEl.ValueKind != JsonValueKind.Object)
            return CliError.Validation("InvalidSecretsJson", "Secrets JSON must contain a 'secrets' object mapping paths to key/value maps.");

        return ExtractJsonSections(context.Value, env.Value, secretsEl);
    }

    private static Result<ParsedSecretsPush> ExtractJsonSections(string context, string env, JsonElement secretsEl)
    {
        var grouped = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        var count = 0;

        foreach (var pathProp in secretsEl.EnumerateObject())
        {
            var section = ParseJsonSection(pathProp);
            if (section.IsFailure)
                return section.Error;

            count += MergeSection(grouped, section.Value.Path, section.Value.Items);
        }

        return count == 0
            ? CliError.Validation("EmptySecretsFile", "Secrets JSON contains no secret entries.")
            : new ParsedSecretsPush(context, env, grouped, count);
    }

    private static Result<(string Path, Dictionary<string, string> Items)> ParseJsonSection(JsonProperty pathProp)
    {
        var normPath = CliInputNormalizer.NormalizePath(pathProp.Name, defaultToRoot: false);
        if (normPath.IsFailure)
            return normPath.Error;

        if (pathProp.Value.ValueKind != JsonValueKind.Object)
            return CliError.Validation("InvalidSecretsJson", $"Path '{pathProp.Name}' must map to a JSON object of string key/value pairs.");

        var items = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in pathProp.Value.EnumerateObject())
        {
            var key = CliInputNormalizer.NormalizeKey(kv.Name);
            if (key.IsFailure)
                return key.Error;
            if (kv.Value.ValueKind != JsonValueKind.String)
                return CliError.Validation("InvalidSecretValue", $"Secret '{key.Value}' under '{normPath.Value}' must be a JSON string.");

            items[key.Value] = kv.Value.GetString() ?? string.Empty;
        }

        return (normPath.Value, items);
    }

    private static int MergeSection(
        Dictionary<string, Dictionary<string, string>> grouped,
        string path,
        Dictionary<string, string> items)
    {
        if (!grouped.TryGetValue(path, out var target))
        {
            grouped[path] = items;
            return items.Count;
        }

        var added = 0;
        foreach (var (key, value) in items)
        {
            if (!target.ContainsKey(key))
                added++;
            target[key] = value;
        }

        return added;
    }

    private static Result<string> ResolveMetadataField(
        string? explicitValue,
        string? fileValue,
        string fieldLabel,
        Func<string?, Result<string>> normalizer)
    {
        if (!string.IsNullOrWhiteSpace(explicitValue) && !string.IsNullOrWhiteSpace(fileValue) &&
            !string.Equals(explicitValue.Trim(), fileValue.Trim(), StringComparison.OrdinalIgnoreCase))
            return CliError.Validation("MetadataMismatch",
                $"CLI --{fieldLabel} '{explicitValue.Trim()}' does not match '{fieldLabel}' in file ('{fileValue.Trim()}').");

        var candidate = !string.IsNullOrWhiteSpace(explicitValue) ? explicitValue : fileValue;
        return normalizer(candidate);
    }

    private static string? ReadOptionalString(JsonElement root, string name) =>
        TryGetPropertyIgnoreCase(root, name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()?.Trim()
            : null;

    private static bool TryGetPropertyIgnoreCase(JsonElement root, string name, out JsonElement value)
    {
        foreach (var prop in root.EnumerateObject())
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
}

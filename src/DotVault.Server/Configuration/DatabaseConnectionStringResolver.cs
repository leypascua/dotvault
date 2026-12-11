namespace DotVault.Server.Configuration;

public static class DatabaseConnectionStringResolver
{
    public const string SqliteContextFullName = "DotVault.Server.Data.Persistence.SqliteDotVaultDbContext";
    public const string SqliteContextShortName = "SqliteDotVaultDbContext";
    public const string SqlServerContextFullName = "DotVault.Server.Data.Persistence.SqlServerDotVaultDbContext";
    public const string SqlServerContextShortName = "SqlServerDotVaultDbContext";

    public static IReadOnlyList<string> GetConnectionStringNames(string? provider = null)
    {
        if (string.Equals(provider, "Sqlite", StringComparison.OrdinalIgnoreCase))
            return [SqliteContextFullName, SqliteContextShortName, DotVaultServerOptionsValidator.DbConnectionStringName];

        if (string.Equals(provider, "SqlServer", StringComparison.OrdinalIgnoreCase))
            return [SqlServerContextFullName, SqlServerContextShortName, DotVaultServerOptionsValidator.DbConnectionStringName];

        return [DotVaultServerOptionsValidator.DbConnectionStringName];
    }

    public static IReadOnlyList<string> GetContextConnectionStringNames(Type contextType)
    {
        var names = new List<string>(3);
        AddDistinct(names, contextType.FullName);
        AddDistinct(names, contextType.Name);
        AddDistinct(names, DotVaultServerOptionsValidator.DbConnectionStringName);
        return names;
    }

    public static string? Resolve(
        IConfiguration configuration,
        string? provider = null,
        Func<string, string?>? getEnvironmentVariable = null) =>
        ResolveFromNames(configuration, GetConnectionStringNames(provider), getEnvironmentVariable);

    public static string? ResolveForContext(
        IConfiguration configuration,
        Type contextType,
        Func<string, string?>? getEnvironmentVariable = null) =>
        ResolveFromNames(configuration, GetContextConnectionStringNames(contextType), getEnvironmentVariable);

    public static string ResolveRequired(
        IConfiguration configuration,
        string? provider = null,
        Func<string, string?>? getEnvironmentVariable = null) =>
        Resolve(configuration, provider, getEnvironmentVariable)
            ?? throw CreateMissingException();

    public static string ResolveRequiredForContext(
        IConfiguration configuration,
        Type contextType,
        Func<string, string?>? getEnvironmentVariable = null) =>
        ResolveForContext(configuration, contextType, getEnvironmentVariable)
            ?? throw CreateMissingException();

    private static string? ResolveFromNames(
        IConfiguration configuration,
        IReadOnlyList<string> names,
        Func<string, string?>? getEnvironmentVariable)
    {
        foreach (var name in names)
        {
            var configured = TrimToNull(configuration.GetConnectionString(name));
            if (configured is not null)
                return configured;
        }

        return TrimToNull(configuration[ServerEnvVars.DbConnectionString])
            ?? TrimToNull((getEnvironmentVariable ?? Environment.GetEnvironmentVariable)(ServerEnvVars.DbConnectionString));
    }

    private static void AddDistinct(List<string> names, string? candidate)
    {
        if (!string.IsNullOrWhiteSpace(candidate) && !names.Contains(candidate, StringComparer.Ordinal))
            names.Add(candidate);
    }

    private static string? TrimToNull(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static InvalidOperationException CreateMissingException() =>
        new($"ConnectionStrings:{DotVaultServerOptionsValidator.DbConnectionStringName} (or {ServerEnvVars.DbConnectionString}) is required.");
}

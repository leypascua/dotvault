using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class PlaceholderExpanderTests
{
    private static readonly Dictionary<string, string> Secrets = new(StringComparer.OrdinalIgnoreCase)
    {
        ["API_URL"] = "https://api.example.com",
        ["DB_PASS"] = "p@ss:word"
    };

    private static (bool Found, string? Value) Lookup(string key) =>
        Secrets.TryGetValue(key, out var val) ? (true, val) : (false, null);

    [Fact]
    public void Expand_LeavesLiteralValuesUntouched()
    {
        var result = PlaceholderExpander.Expand("30", Lookup);
        Assert.True(result.IsSuccess);
        Assert.False(result.Value.HadPlaceholders);
        Assert.Equal("30", result.Value.ExpandedValue);
    }

    [Fact]
    public void Expand_SubstitutesMultiplePlaceholdersAndDefaults()
    {
        var result = PlaceholderExpander.Expand("${API_URL}/v1;Pwd=${DB_PASS};Mode=${MISSING:-fallback}", Lookup);
        Assert.True(result.IsSuccess);
        Assert.True(result.Value.HadPlaceholders);
        Assert.Equal("https://api.example.com/v1;Pwd=p@ss:word;Mode=fallback", result.Value.ExpandedValue);
    }

    [Fact]
    public void Expand_FailsWhenSecretMissingAndNotOptional()
    {
        var result = PlaceholderExpander.Expand("Bearer ${UNKNOWN_TOKEN}", Lookup, allowMissing: false);
        Assert.True(result.IsFailure);
        Assert.Equal("MissingSecret", result.Error.Code);
        Assert.Contains("UNKNOWN_TOKEN", result.Error.Message);
    }

    [Fact]
    public void Expand_PreservesTokenWhenAllowMissingIsTrue()
    {
        var result = PlaceholderExpander.Expand("Bearer ${UNKNOWN_TOKEN}", Lookup, allowMissing: true);
        Assert.True(result.IsSuccess);
        Assert.Equal("Bearer ${UNKNOWN_TOKEN}", result.Value.ExpandedValue);
    }
}

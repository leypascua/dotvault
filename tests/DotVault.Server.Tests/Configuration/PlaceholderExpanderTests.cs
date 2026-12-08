using DotVault.Server.Common;
using DotVault.Server.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class PlaceholderExpanderTests
{
    [Fact]
    public void ExpandString_ReplacesRequiredDefaultAndEmptyDefaultPlaceholders()
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["HOST"] = "vault.internal",
            ["EMPTY_VAR"] = ""
        };

        var result = PlaceholderExpander.ExpandString(
            "https://${HOST}/${AUDIENCE:-dotvault-api}/${EMPTY_VAR:-fallback}/${OPT:-}",
            env);

        Assert.True(result.IsSuccess);
        Assert.Equal("https://vault.internal/dotvault-api/fallback/", result.Value);
    }

    [Fact]
    public void ExpandAll_CollectsAllMissingRequiredVariablesWithoutLeakingValues()
    {
        var entries = new Dictionary<string, string?>
        {
            ["A"] = "${MISSING_ONE}",
            ["B"] = "prefix-${PRESENT}-${MISSING_TWO}",
            ["C"] = "${HAS_DEFAULT:-ok}"
        };
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["PRESENT"] = "super-secret-value"
        };

        var result = PlaceholderExpander.ExpandAll(entries, env);

        Assert.True(result.IsFailure);
        Assert.Equal(ErrorKind.Validation, result.Error.Kind);
        Assert.Contains("MISSING_ONE", result.Error.Message);
        Assert.Contains("MISSING_TWO", result.Error.Message);
        Assert.DoesNotContain("super-secret-value", result.Error.Message);
    }
}

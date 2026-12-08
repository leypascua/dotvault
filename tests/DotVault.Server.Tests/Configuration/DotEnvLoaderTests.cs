using DotVault.Server.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class DotEnvLoaderTests
{
    [Fact]
    public void Parse_HandlesCommentsExportsQuotesAndEscapes()
    {
        var lines = new[]
        {
            "",
            "   # full-line comment",
            "PLAIN=hello world",
            "export EXPORTED_KEY=value_1",
            "SINGLE='keep \\n literal'",
            "DOUBLE=\"line1\\nline2\\t\\\"quoted\\\"\\\\end\"",
            "NO_EQUALS_IGNORED",
            "  SPACED_KEY =  trimmed_val  "
        };

        var parsed = DotEnvLoader.Parse(lines);

        Assert.Equal("hello world", parsed["PLAIN"]);
        Assert.Equal("value_1", parsed["EXPORTED_KEY"]);
        Assert.Equal(@"keep \n literal", parsed["SINGLE"]);
        Assert.Equal("line1\nline2\t\"quoted\"\\end", parsed["DOUBLE"]);
        Assert.Equal("trimmed_val", parsed["SPACED_KEY"]);
        Assert.False(parsed.ContainsKey("NO_EQUALS_IGNORED"));
    }

    [Fact]
    public void LoadMergedEnvironment_RespectsDotEnvThenEnvSpecificThenProcessPrecedence()
    {
        var tempDir = CreateTempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(tempDir, ".env"), "A=from_base\nB=from_base\nC=from_base\n");
            File.WriteAllText(Path.Combine(tempDir, ".env.Staging"), "B=from_staging\nC=from_staging\n");
            var processEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["C"] = "from_process",
                ["D"] = "only_process"
            };

            var merged = DotEnvLoader.LoadMergedEnvironment(tempDir, "Staging", processEnv);

            Assert.Equal("from_base", merged["A"]);
            Assert.Equal("from_staging", merged["B"]);
            Assert.Equal("from_process", merged["C"]);
            Assert.Equal("only_process", merged["D"]);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static string CreateTempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dotvault-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}

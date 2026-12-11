using DotVault.Cli.Core;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class DevelopmentDotEnvBootstrapTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"dotvault-dev-env-{Guid.NewGuid():N}");

    public DevelopmentDotEnvBootstrapTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }

    [Fact]
    public void ResolveEnvironmentName_PrefersAspNetCoreThenDotNetThenProduction()
    {
        Assert.Equal("Staging", DevelopmentDotEnvBootstrap.ResolveEnvironmentName(k => k switch
        {
            "ASPNETCORE_ENVIRONMENT" => "Staging",
            "DOTNET_ENVIRONMENT" => "Development",
            _ => null
        }));
        Assert.Equal("Development", DevelopmentDotEnvBootstrap.ResolveEnvironmentName(k =>
            k == "DOTNET_ENVIRONMENT" ? "Development" : null));
        Assert.Equal("Production", DevelopmentDotEnvBootstrap.ResolveEnvironmentName(_ => null));
    }

#if DEBUG
    [Fact]
    public void LoadIfDebugDevelopment_LoadsWorkspaceRootAndRespectsPrecedence()
    {
        var workspaceRoot = Path.Combine(_tempRoot, "repo");
        var projectDir = Path.Combine(workspaceRoot, "src", "DotVault.Server");
        var baseDir = Path.Combine(projectDir, "bin", "Debug", "net10.0");
        var customConfigDir = Path.Combine(_tempRoot, "custom-cfg");
        Directory.CreateDirectory(baseDir);
        Directory.CreateDirectory(customConfigDir);
        File.WriteAllText(Path.Combine(workspaceRoot, "DotVault.slnx"), "<Solution />");

        File.WriteAllLines(Path.Combine(workspaceRoot, ".env"), [
            "# root comment",
            "export FROM_ROOT=root-base",
            "SHARED=root-base",
            "CONFIG_WIN=root-base",
            "PROCESS_WIN=root-base",
            "PASSWORD_HASH=Pass#123 # inline comment",
            "QUOTED=\"line1\\nline2\"",
            "SINGLE='keep \\n raw'"
        ]);
        File.WriteAllText(Path.Combine(workspaceRoot, ".env.Development"), "SHARED=root-dev\n");
        File.WriteAllText(Path.Combine(baseDir, ".env"), "SHARED=base-dir\n");
        File.WriteAllText(Path.Combine(projectDir, ".env.Development"), "SHARED=project-dev\nCONFIG_WIN=project-dev\n");
        File.WriteAllText(Path.Combine(customConfigDir, ".env.Development"), "CONFIG_WIN=custom-cfg\n");

        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Development",
            ["DOTVAULT_SERVER_DEVELOPMENT_CONFIGURATION"] = customConfigDir,
            ["PROCESS_WIN"] = "from-process"
        };

        DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment(
            projectDir,
            baseDir,
            key => env.TryGetValue(key, out var val) ? val : null,
            (key, val) => env[key] = val,
            "DOTVAULT_SERVER_DEVELOPMENT_CONFIGURATION");

        Assert.Equal("root-base", env["FROM_ROOT"]);
        Assert.Equal("project-dev", env["SHARED"]);
        Assert.Equal("custom-cfg", env["CONFIG_WIN"]);
        Assert.Equal("from-process", env["PROCESS_WIN"]);
        Assert.Equal("Pass#123", env["PASSWORD_HASH"]);
        Assert.Equal("line1\nline2", env["QUOTED"]);
        Assert.Equal(@"keep \n raw", env["SINGLE"]);
    }

    [Fact]
    public void LoadIfDebugDevelopment_CliRunFromWorkspaceRoot_PrefersProjectCopiedBaseDirOverRoot()
    {
        var workspaceRoot = Path.Combine(_tempRoot, "repo");
        var baseDir = Path.Combine(workspaceRoot, "src", "DotVault.Cli", "bin", "Debug", "net10.0");
        Directory.CreateDirectory(baseDir);
        File.WriteAllText(Path.Combine(workspaceRoot, "DotVault.slnx"), "<Solution />");
        File.WriteAllText(Path.Combine(workspaceRoot, ".env"), "DOTVAULT_CLI_ENDPOINT_URL=https://root.local\nDOTVAULT_CLI_PROFILE=root\n");
        File.WriteAllText(Path.Combine(baseDir, ".env.Development"), "DOTVAULT_CLI_PROFILE=cli-local\n");

        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["DOTNET_ENVIRONMENT"] = "Development"
        };

        DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment(
            workspaceRoot,
            baseDir,
            key => env.TryGetValue(key, out var val) ? val : null,
            (key, val) => env[key] = val);

        Assert.Equal("https://root.local", env["DOTVAULT_CLI_ENDPOINT_URL"]);
        Assert.Equal("cli-local", env["DOTVAULT_CLI_PROFILE"]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Testing")]
    public void LoadIfDebugDevelopment_NonDevelopmentEnvironment_LoadsNothing(string? environmentName)
    {
        var workspaceRoot = Path.Combine(_tempRoot, "repo");
        var baseDir = Path.Combine(workspaceRoot, "src", "DotVault.Cli", "bin", "Debug", "net10.0");
        Directory.CreateDirectory(baseDir);
        File.WriteAllText(Path.Combine(workspaceRoot, "DotVault.slnx"), "<Solution />");
        File.WriteAllText(Path.Combine(workspaceRoot, ".env"), "SHOULD_NOT_LOAD=1\n");

        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        if (environmentName is not null)
            env["ASPNETCORE_ENVIRONMENT"] = environmentName;

        DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment(
            workspaceRoot,
            baseDir,
            key => env.TryGetValue(key, out var val) ? val : null,
            (key, val) => env[key] = val);

        Assert.False(env.ContainsKey("SHOULD_NOT_LOAD"));
    }
#else
    [Fact]
    public void LoadIfDebugDevelopment_InReleaseBuild_LoadsNothingEvenInDevelopment()
    {
        var workspaceRoot = Path.Combine(_tempRoot, "repo");
        var baseDir = Path.Combine(workspaceRoot, "src", "DotVault.Server", "bin", "Release", "net10.0");
        Directory.CreateDirectory(baseDir);
        File.WriteAllText(Path.Combine(workspaceRoot, "DotVault.slnx"), "<Solution />");
        File.WriteAllText(Path.Combine(workspaceRoot, ".env"), "SHOULD_NOT_LOAD_IN_RELEASE=1\n");

        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Development"
        };

        DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment(
            workspaceRoot,
            baseDir,
            key => env.TryGetValue(key, out var val) ? val : null,
            (key, val) => env[key] = val,
            "DOTVAULT_SERVER_DEVELOPMENT_CONFIGURATION");

        Assert.False(env.ContainsKey("SHOULD_NOT_LOAD_IN_RELEASE"));
    }
#endif
}

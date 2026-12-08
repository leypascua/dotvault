using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using DotVault.Server.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class RestrictedFileWriterTests : IDisposable
{
    private readonly string _tempDir;

    public RestrictedFileWriterTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void WriteAllText_WritesUtf8WithoutBomAndLeavesNoTempFiles()
    {
        var target = Path.Combine(_tempDir, ".env.Production");
        RestrictedFileWriter.WriteAllText(target, "KEY=\"value\"\n", overwrite: false);

        var rawBytes = File.ReadAllBytes(target);
        Assert.False(rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF);
        Assert.Equal("KEY=\"value\"\n", File.ReadAllText(target));
        Assert.Single(Directory.GetFiles(_tempDir));
    }

    [Fact]
    public void WriteAllText_ThrowsWhenFileExistsAndOverwriteIsFalse()
    {
        var target = Path.Combine(_tempDir, ".env.Production");
        RestrictedFileWriter.WriteAllText(target, "FIRST=1\n", overwrite: false);

        Assert.Throws<IOException>(() => RestrictedFileWriter.WriteAllText(target, "SECOND=2\n", overwrite: false));
        Assert.Equal("FIRST=1\n", File.ReadAllText(target));
    }

    [Fact]
    public void WriteAllText_OnWindows_SetsProtectedNarrowNtfsAcls()
    {
        if (!OperatingSystem.IsWindows())
            return;

        AssertWindowsNarrowNtfsAcls();
    }

    [SupportedOSPlatform("windows")]
    private void AssertWindowsNarrowNtfsAcls()
    {
        var target = Path.Combine(_tempDir, ".onboarding-token");
        RestrictedFileWriter.WriteAllText(target, "secret-token\n", overwrite: true);

        var security = new FileInfo(target).GetAccessControl();
        Assert.True(security.AreAccessRulesProtected);

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToList();

        Assert.All(rules, r => Assert.False(r.IsInherited));
        Assert.All(rules, r => Assert.Equal(AccessControlType.Allow, r.AccessControlType));

        var allowedSids = rules.Select(r => r.IdentityReference).ToHashSet();
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

        Assert.Contains(adminsSid, allowedSids);
        Assert.Contains(systemSid, allowedSids);

        using var current = WindowsIdentity.GetCurrent();
        if (current.User is not null)
            Assert.Contains(current.User, allowedSids);

        var expectedCount = current.User is not null && !current.User.Equals(systemSid) ? 3 : 2;
        Assert.Equal(expectedCount, allowedSids.Count);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}

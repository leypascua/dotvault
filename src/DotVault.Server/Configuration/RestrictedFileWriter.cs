using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace DotVault.Server.Configuration;

public static class RestrictedFileWriter
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static void WriteAllText(string targetPath, string content, bool overwrite = false)
    {
        var fullPath = Path.GetFullPath(targetPath);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException($"Cannot determine directory for '{fullPath}'.");

        if (!overwrite && File.Exists(fullPath))
            throw new IOException($"Target file already exists: '{fullPath}'.");

        Directory.CreateDirectory(directory);
        var tempPath = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");

        try
        {
            if (OperatingSystem.IsWindows())
                WriteWindowsRestricted(tempPath, fullPath, content, overwrite);
            else
                WriteUnixRestricted(tempPath, fullPath, content, overwrite);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    public static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [SupportedOSPlatform("windows")]
    public static FileSecurity CreateNarrowWindowsFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        AddFullControl(security, adminsSid);
        AddFullControl(security, systemSid);

        using var currentIdentity = WindowsIdentity.GetCurrent();
        if (currentIdentity.User is not null && !currentIdentity.User.Equals(systemSid))
            AddFullControl(security, currentIdentity.User);

        return security;
    }

    [SupportedOSPlatform("windows")]
    private static void WriteWindowsRestricted(string tempPath, string targetPath, string content, bool overwrite)
    {
        var security = CreateNarrowWindowsFileSecurity();
        var bytes = Utf8NoBom.GetBytes(content);
        var tempInfo = new FileInfo(tempPath);

        using (var stream = tempInfo.Create(
            FileMode.CreateNew,
            FileSystemRights.Write | FileSystemRights.Read,
            FileShare.None,
            4096,
            FileOptions.None,
            security))
        {
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush(flushToDisk: true);
        }

        File.Move(tempPath, targetPath, overwrite);
        new FileInfo(targetPath).SetAccessControl(security);
    }

    [UnsupportedOSPlatform("windows")]
    private static void WriteUnixRestricted(string tempPath, string targetPath, string content, bool overwrite)
    {
        var bytes = Utf8NoBom.GetBytes(content);
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        };

        using (var stream = File.Open(tempPath, options))
        {
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush(flushToDisk: true);
        }

        File.Move(tempPath, targetPath, overwrite);
    }

    [SupportedOSPlatform("windows")]
    private static void AddFullControl(FileSecurity security, IdentityReference identity) =>
        security.AddAccessRule(new FileSystemAccessRule(
            identity, FileSystemRights.FullControl, AccessControlType.Allow));
}

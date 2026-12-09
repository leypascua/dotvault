using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace DotVault.Cli.Common;

public static class RestrictedFileStore
{
    private const string DpapiPrefix = "dpapi:";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] DpapiEntropy = "DotVault.Cli.ProfileSecret.v1"u8.ToArray();

    public static void WriteAllText(string targetPath, string content, bool overwrite = true)
    {
        var fullPath = Path.GetFullPath(targetPath);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException($"Cannot determine directory for '{fullPath}'.");

        if (!overwrite && File.Exists(fullPath))
            throw new IOException($"Target file already exists: '{fullPath}'.");

        Directory.CreateDirectory(directory);
        var tempPath = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        WriteAtomic(tempPath, fullPath, content, overwrite);
    }

    public static string ProtectSecret(string plaintext)
    {
        if (!OperatingSystem.IsWindows())
            return plaintext;

        var raw = Utf8NoBom.GetBytes(plaintext);
        try
        {
            var protectedBytes = ProtectedData.Protect(raw, DpapiEntropy, DataProtectionScope.CurrentUser);
            return DpapiPrefix + Convert.ToBase64String(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public static Result<string> UnprotectSecret(string stored)
    {
        if (!stored.StartsWith(DpapiPrefix, StringComparison.Ordinal))
            return stored;

        if (!OperatingSystem.IsWindows())
            return CliError.Configuration("DpapiUnsupported", "Profile secret was encrypted with Windows DPAPI and cannot be decrypted on this OS.");

        return UnprotectWindowsDpapi(stored[DpapiPrefix.Length..]);
    }

    public static bool IsDpapiProtected(string? stored) =>
        !string.IsNullOrEmpty(stored) && stored.StartsWith(DpapiPrefix, StringComparison.Ordinal);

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

    private static void WriteAtomic(string tempPath, string targetPath, string content, bool overwrite)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                WriteWindowsRestricted(tempPath, targetPath, content, overwrite);
            else
                WriteUnixRestricted(tempPath, targetPath, content, overwrite);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private static Result<string> UnprotectWindowsDpapi(string base64)
    {
        try
        {
            var cipherBytes = Convert.FromBase64String(base64);
            var raw = ProtectedData.Unprotect(cipherBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
            try
            {
                return Utf8NoBom.GetString(raw);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(raw);
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return CliError.Configuration("ProfileSecretDecryptFailed",
                "Failed to decrypt stored profile secret with Windows DPAPI. Re-run 'dotvault profile set' under the current user account.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WriteWindowsRestricted(string tempPath, string targetPath, string content, bool overwrite)
    {
        var security = CreateNarrowWindowsFileSecurity();
        var bytes = Utf8NoBom.GetBytes(content);
        using (var stream = new FileInfo(tempPath).Create(
            FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.Read, FileShare.None, 4096, FileOptions.None, security))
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
    private static FileSecurity CreateNarrowWindowsFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        AddFullControl(security, admins);
        AddFullControl(security, system);

        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null && !identity.User.Equals(system))
            AddFullControl(security, identity.User);

        return security;
    }

    [SupportedOSPlatform("windows")]
    private static void AddFullControl(FileSecurity security, IdentityReference identity) =>
        security.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl, AccessControlType.Allow));
}

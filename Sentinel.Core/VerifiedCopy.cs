namespace Sentinel.Core;

public sealed record CopyEvidence(bool Created, bool Verified, string Status, string? Sha256, long? Bytes);

// Explicit single-file backup / recovery to a new destination. No deletion or overwrites.
public static class VerifiedCopy
{
    private static CopyEvidence Fail(string status, bool created = false) =>
        new(created, false, status, null, null);

    private static bool ValidDestination(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.Length < 4 ||
            !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            path.AsSpan(2).Contains(':')) return false;
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full);
        if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed) return false;
        var parent = new FileInfo(full).Directory;
        if (parent is null || !parent.Exists) return false;
        const FileAttributes excluded = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
        for (var dir = parent; dir is not null; dir = dir.Parent)
            if ((dir.Attributes & excluded) != 0) return false;
        return true;
    }

    public static CopyEvidence Create(string source, string destination, string? expected = null)
    {
        if (!OperatingSystem.IsWindows()) return Fail("Windows verified copy unavailable");
        bool created = false;
        try
        {
            if (!string.IsNullOrEmpty(expected) && !FileIntegrity.ValidHash(expected))
                return Fail("Expected SHA-256 must contain 64 hexadecimal characters");
            if (!ValidDestination(destination)) return Fail("Choose a new file on a local fixed drive in an existing unlinked folder");
            var original = FileIntegrity.ReviewSelectedFile(source);
            if (!original.Success) return Fail(original.Status);
            using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
            var locked = FileIntegrity.HashStream(input);
            if (!locked.Success || locked.Sha256 != original.Sha256)
                return Fail("Source changed before copy; retry");
            if (!string.IsNullOrEmpty(expected) && !string.Equals(locked.Sha256, expected, StringComparison.OrdinalIgnoreCase))
                return Fail("Source does not match supplied fingerprint; no copy created");
            input.Position = 0;
            using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.ReadWrite,
                FileShare.None, 64 * 1024, FileOptions.SequentialScan);
            created = true;
            var buffer = new byte[64 * 1024];
            long copied = 0;
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) != 0)
            {
                if (read > FileIntegrity.MaxBytes - copied)
                    return Fail("Copy limit exceeded; incomplete new file retained", true);
                output.Write(buffer, 0, read);
                copied += read;
            }
            output.Flush(true);
            output.Position = 0;
            var check = FileIntegrity.HashStream(output);
            if (!check.Success || check.Sha256 != locked.Sha256 || check.Bytes != locked.Bytes)
                return Fail("Verification failed; new file retained for manual review", true);
            return new(true, true, "New file created and byte fingerprint verified", check.Sha256, check.Bytes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException)
        {
            return Fail(created ? "Copy interrupted; new file may be incomplete. No automatic deletion." :
                "Cannot create new file; destination may already exist or access is denied. No overwrite attempted.", created);
        }
    }
}

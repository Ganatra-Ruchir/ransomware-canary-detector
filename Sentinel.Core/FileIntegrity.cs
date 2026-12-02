using System.Security.Cryptography;

namespace Sentinel.Core;

public sealed record FileFingerprint(string Status, string? Sha256, long? Bytes)
{
    public bool Success => Sha256 is not null;
}

// An explicit, read-only fingerprint of one selected local file. Not malware scanning.
public static class FileIntegrity
{
    public const long MaxBytes = 64 * 1024 * 1024;
    private static FileFingerprint Unknown(string reason) => new(reason, null, null);

    public static FileFingerprint HashStream(Stream input, long limit = MaxBytes)
    {
        if (limit < 0 || limit > MaxBytes) throw new ArgumentOutOfRangeException(nameof(limit));
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        long total = 0;
        while (true)
        {
            var count = input.Read(buffer, 0, (int)Math.Min(buffer.Length, limit - total + 1));
            if (count == 0) break;
            if (count > limit - total) return Unknown("File exceeds review limit");
            hash.AppendData(buffer, 0, count);
            total += count;
        }
        return new("Fingerprint calculated; no safety verdict", Convert.ToHexString(hash.GetHashAndReset()), total);
    }

    public static bool ValidHash(string? value) => value is { Length: 64 } &&
        value.All(c => char.IsAsciiHexDigit(c));

    public static string Compare(string? observed, string? expected)
    {
        if (!ValidHash(observed)) return "No valid fingerprint";
        if (!ValidHash(expected)) return "Enter exactly 64 hexadecimal characters";
        return string.Equals(observed, expected, StringComparison.OrdinalIgnoreCase)
            ? "Matches supplied fingerprint; source trust is not verified"
            : "Does not match supplied fingerprint";
    }

    public static FileFingerprint ReviewSelectedFile(string path, long limit = MaxBytes)
    {
        if (limit < 0 || limit > MaxBytes) throw new ArgumentOutOfRangeException(nameof(limit));
        if (!OperatingSystem.IsWindows()) return Unknown("Windows file review unavailable");
        try
        {
            // Reject UNC/device paths and alternate data streams; do not follow reparse points.
            if (!Path.IsPathFullyQualified(path) || path.Length < 3 ||
                !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
                path.AsSpan(2).Contains(':'))
                return Unknown("Select a local drive file");
            var full = Path.GetFullPath(path);
            var root = Path.GetPathRoot(full);
            if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed)
                return Unknown("Only local fixed drives are supported");
            const FileAttributes excluded = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
            var file = new FileInfo(full);
            if (!file.Exists || (file.Attributes & (excluded | FileAttributes.Directory)) != 0)
                return Unknown("File unavailable or unsupported");
            for (var parent = file.Directory; parent is not null; parent = parent.Parent)
                if ((parent.Attributes & excluded) != 0) return Unknown("Linked or offline path is unsupported");
            if (file.Length > limit) return Unknown("File exceeds review limit");
            var beforeLength = file.Length;
            var beforeWrite = file.LastWriteTimeUtc;
            using var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024,
                FileOptions.SequentialScan);
            var result = HashStream(stream, limit);
            file.Refresh();
            if (!file.Exists || (file.Attributes & excluded) != 0 || file.Length != beforeLength ||
                file.LastWriteTimeUtc != beforeWrite || (result.Success && result.Bytes != beforeLength))
                return Unknown("File changed during review; retry");
            return result;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or NotSupportedException)
        {
            return Unknown("File unavailable or access denied");
        }
    }
}

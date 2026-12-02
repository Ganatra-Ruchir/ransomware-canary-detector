namespace Sentinel.Core;

public sealed record BatchCopyRow(string Name, string Status, bool Created, bool Verified, string? Sha256);
public sealed record BatchCopyResult(string Status, IReadOnlyList<BatchCopyRow> Files);

public static class BatchRecovery
{
    public const int MaxFiles = 16;
    // One explicit selected set, each file bounded by VerifiedCopy's 64 MiB cap.
    // No automatic retry, cleanup, overwriting, folder traversal or rollback deletion.
    public static BatchCopyResult Create(IReadOnlyList<string> sources, string destination,
        CancellationToken cancellation = default)
    {
        if (!OperatingSystem.IsWindows()) return new("Windows backup unavailable", Array.Empty<BatchCopyRow>());
        if (sources.Count is < 1 or > MaxFiles) return new("Select 1 to 16 files", Array.Empty<BatchCopyRow>());
        try
        {
            if (!Path.IsPathFullyQualified(destination) || destination.Length < 4 ||
                !char.IsAsciiLetter(destination[0]) || destination[1] != ':' || destination[2] != '\\' ||
                destination.AsSpan(2).Contains(':'))
                return new("Select a local destination folder", Array.Empty<BatchCopyRow>());
            var target = new DirectoryInfo(Path.GetFullPath(destination));
            var root = Path.GetPathRoot(target.FullName);
            if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed || !target.Exists || target.Parent is null)
                return new("Select an existing local fixed-drive folder, not a drive root", Array.Empty<BatchCopyRow>());
            const FileAttributes excluded = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
            for (var dir = target; dir is not null; dir = dir.Parent)
                if ((dir.Attributes & excluded) != 0)
                    return new("Linked or offline folders are unsupported", Array.Empty<BatchCopyRow>());
            var names = sources.Select(Path.GetFileName).ToArray();
            if (names.Any(string.IsNullOrWhiteSpace) || names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
                return new("Duplicate or invalid destination names; select a different set", Array.Empty<BatchCopyRow>());
            // Preflight before writes. CreateNew inside VerifiedCopy still handles a concurrent collision.
            foreach (var name in names)
            {
                var path = Path.Combine(target.FullName, name!);
                if (File.Exists(path) || Directory.Exists(path))
                    return new("A destination already exists; no copies created", Array.Empty<BatchCopyRow>());
            }
            var results = new List<BatchCopyRow>();
            for (int i = 0; i < sources.Count; i++)
            {
                if (cancellation.IsCancellationRequested)
                    return new("Cancelled between files; previously created files retained", results);
                var name = names[i]!;
                var result = VerifiedCopy.Create(sources[i], Path.Combine(target.FullName, name));
                results.Add(new(name, result.Status, result.Created, result.Verified, result.Sha256));
                if (!result.Verified)
                    return new("Stopped on first failed verification; review retained files manually", results);
            }
            return new("All selected files copied and verified; no system image or metadata guarantee", results);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException)
        { return new("Invalid or unavailable destination", Array.Empty<BatchCopyRow>()); }
    }
}

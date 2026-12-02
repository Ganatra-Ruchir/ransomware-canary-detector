namespace Sentinel.Core;

public sealed record StorageEntry(string Name, long Bytes, DateTimeOffset ModifiedAt, int SameSizeCandidates);
public sealed record StorageAuditResult(string Status, IReadOnlyList<StorageEntry> Entries,
    int FilesObserved, int Skipped, long ObservedBytes, bool Complete);

public static class StorageAudit
{
    public const int MaxEntries = 5000, DisplayLimit = 250;
    private const FileAttributes Excluded = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
    private static StorageAuditResult Unavailable(string status) =>
        new(status, Array.Empty<StorageEntry>(), 0, 0, 0, false);

    // Read immediate child metadata only. Never read file contents, traverse subfolders or delete.
    public static StorageAuditResult Inspect(string path, CancellationToken cancellation = default)
    {
        if (!OperatingSystem.IsWindows()) return Unavailable("Windows local folder review unavailable");
        try
        {
            if (!Path.IsPathFullyQualified(path) || path.Length < 4 ||
                !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
                path.AsSpan(2).Contains(':')) return Unavailable("Select a local folder, not a drive root");
            var folder = new DirectoryInfo(Path.GetFullPath(path));
            var root = Path.GetPathRoot(folder.FullName);
            if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed || !folder.Exists || folder.Parent is null)
                return Unavailable("Select an existing local fixed-drive folder");
            for (var parent = folder; parent is not null; parent = parent.Parent)
                if ((parent.Attributes & Excluded) != 0) return Unavailable("Linked or offline folders are unsupported");
            var files = new List<StorageEntry>();
            int seen = 0, skipped = 0;
            bool partial = false;
            long total = 0;
            foreach (var entry in folder.EnumerateFileSystemInfos("*", new EnumerationOptions {
                RecurseSubdirectories = false, IgnoreInaccessible = false, AttributesToSkip = 0 }))
            {
                if (cancellation.IsCancellationRequested) return Unavailable("Folder review cancelled");
                if (++seen > MaxEntries) { partial = true; break; }
                try
                {
                    if (entry is not FileInfo file || (file.Attributes & (Excluded | FileAttributes.Directory)) != 0)
                    { skipped++; continue; }
                    var length = file.Length;
                    if (length < 0 || total > long.MaxValue - length) { skipped++; partial = true; continue; }
                    total += length;
                    files.Add(new(file.Name, length, new DateTimeOffset(file.LastWriteTimeUtc), 0));
                }
                catch (Exception e) when (Expected(e)) { skipped++; partial = true; }
            }
            var sizes = files.GroupBy(x => x.Bytes).ToDictionary(x => x.Key, x => x.Count());
            var display = files.OrderByDescending(x => x.Bytes).ThenBy(x => x.Name,StringComparer.OrdinalIgnoreCase)
                .Take(DisplayLimit).Select(x => x with { SameSizeCandidates = sizes[x.Bytes] - 1 }).ToArray();
            return new(partial ? "Partial metadata observation" : "Immediate file metadata observed; no contents read",
                display, files.Count, skipped, total, !partial);
        }
        catch (Exception e) when (Expected(e)) { return Unavailable("Folder metadata unavailable or access denied"); }
    }

    private static bool Expected(Exception e) => e is IOException or UnauthorizedAccessException or
        ArgumentException or NotSupportedException or System.Security.SecurityException;
}

namespace Sentinel.Core;

public sealed record FolderPolicy(bool Names, bool Modifications);
public sealed record FolderEvent(DateTimeOffset At, string Kind, string Name);
public sealed record FolderEvidence(IReadOnlyList<FolderEvent> Events, int Discarded, bool CoverageLost, bool Active);

// Explicit, nonrecursive, metadata-only observation of one selected local folder.
public sealed class FolderWatchSession : IDisposable
{
    public const int Limit = 500;
    private readonly object gate = new();
    private readonly Queue<FolderEvent> events = new();
    private readonly FileSystemWatcher watcher;
    private int discarded;
    private bool lost, active = true;

    public FolderWatchSession(string path, FolderPolicy policy)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!policy.Names && !policy.Modifications) throw new ArgumentException("Select at least one event type.");
        if (!Path.IsPathFullyQualified(path) || path.Length < 3 ||
            !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            path.AsSpan(2).Contains(':')) throw new ArgumentException("Select a local folder.");
        var folder = new DirectoryInfo(Path.GetFullPath(path));
        var root = Path.GetPathRoot(folder.FullName);
        if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed || !folder.Exists)
            throw new ArgumentException("Only existing local fixed-drive folders are supported.");
        if (folder.Parent is null) throw new ArgumentException("Select a folder, not a drive root.");
        const FileAttributes excluded = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
        for (var dir = folder; dir is not null; dir = dir.Parent)
            if ((dir.Attributes & excluded) != 0) throw new ArgumentException("Linked or offline folders are unsupported.");
        watcher = new FileSystemWatcher(folder.FullName) {
            IncludeSubdirectories = false,
            InternalBufferSize = 8192,
            NotifyFilter = (policy.Names ? NotifyFilters.FileName | NotifyFilters.DirectoryName : 0) |
                (policy.Modifications ? NotifyFilters.LastWrite | NotifyFilters.Size : 0)
        };
        watcher.Created += (_, e) => { if (policy.Names) Record("Created", e.Name); };
        watcher.Deleted += (_, e) => { if (policy.Names) Record("Deleted", e.Name); };
        watcher.Renamed += (_, e) => { if (policy.Names) Record("Renamed", e.Name); };
        watcher.Changed += (_, e) => { if (policy.Modifications) Record("Changed", e.Name); };
        watcher.Error += (_, _) => { lock (gate) { if (active) lost = true; } };
        try { watcher.EnableRaisingEvents = true; }
        catch { watcher.Dispose(); throw; }
    }
    private void Record(string kind, string? name)
    {
        lock (gate)
        {
            if (!active) return;
            if (events.Count == Limit) { events.Dequeue(); if (discarded < int.MaxValue) discarded++; }
            events.Enqueue(new(DateTimeOffset.UtcNow, kind, Path.GetFileName(name) ?? "Unknown"));
        }
    }
    public FolderEvidence Snapshot()
    {
        lock (gate) return new(events.Reverse().ToArray(), discarded, lost, active);
    }
    public void Dispose()
    {
        lock (gate) { if (!active) return; active = false; }
        watcher.Dispose();
    }
}

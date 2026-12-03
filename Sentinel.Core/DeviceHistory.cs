using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel.Core;

public sealed record ObservedCount(int Observed, bool Complete)
{
    [JsonIgnore] public string Display => Complete ? Observed.ToString("N0") : Observed == 0 ? "Unknown" : $"{Observed:N0}+";
}

public sealed record DeviceHistoryPoint(DateTimeOffset At, ObservedCount Applications, ObservedCount Processes,
    ObservedCount Tcp, ObservedCount Drives)
{
    public static DeviceHistoryPoint FromSnapshot(Snapshot snapshot) => new(snapshot.CapturedAt.ToUniversalTime(),
        new(snapshot.Applications.Items.Count, snapshot.Applications.Complete),
        new(snapshot.Processes.Items.Count, snapshot.Processes.Complete),
        new(snapshot.Connections.Items.Count, snapshot.Connections.Complete),
        new(snapshot.Drives.Items.Count, snapshot.Drives.Complete));
}

public sealed record HistoryDocument(int Schema, DeviceHistoryPoint[] Points);
public sealed record HistoryResult(string Status, IReadOnlyList<DeviceHistoryPoint>? Points)
{
    public bool Success => Points is not null;
}

// Only aggregate counts and acquisition flags; no process names, paths, IPs, file content, or device identifiers.
public sealed class DeviceHistory
{
    public const int Limit = 120, MaxBytes = 128 * 1024;
    private readonly List<DeviceHistoryPoint> points = new();
    public IReadOnlyList<DeviceHistoryPoint> Points => points.ToArray();
    public void Add(Snapshot snapshot) => Add(DeviceHistoryPoint.FromSnapshot(snapshot));
    public void Add(DeviceHistoryPoint point)
    {
        if (!Valid(point)) throw new ArgumentException("Invalid history observation");
        if (points.Contains(point)) return;
        points.Add(point);
        points.Sort((a,b) => a.At.CompareTo(b.At));
        if (points.Count > Limit) points.RemoveRange(0, points.Count - Limit);
    }
    public void Clear() => points.Clear();
    public void Replace(IReadOnlyList<DeviceHistoryPoint> imported)
    {
        if (imported.Count > Limit || imported.Any(p => !Valid(p))) throw new ArgumentException("Invalid history");
        points.Clear();
        foreach (var p in imported) Add(p);
    }
    private static bool CountValid(ObservedCount? value) => value is not null && value.Observed is >= 0 and <= 10000;
    private static bool Valid(DeviceHistoryPoint? point) => point is not null && point.At.Offset == TimeSpan.Zero &&
        point.At.Year >= 2000 && point.At <= DateTimeOffset.UtcNow.AddMinutes(5) &&
        CountValid(point.Applications) && CountValid(point.Processes) && CountValid(point.Tcp) && CountValid(point.Drives);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true
    };
    public static byte[] Encode(IReadOnlyList<DeviceHistoryPoint> rows)
    {
        if (rows.Count > Limit || rows.Any(p => !Valid(p))) throw new ArgumentException("Invalid history");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new HistoryDocument(1, rows.ToArray()), JsonOptions);
        if (bytes.Length > MaxBytes) throw new ArgumentException("History exceeds size limit");
        return bytes;
    }
    public static HistoryResult Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0 || bytes.Length > MaxBytes) return new("History file empty or too large", null);
        try
        {
            // Require every property, including flags. Missing booleans must not become false silently.
            using var json = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            var root = json.RootElement;
            if (!ExactProperties(root, "Schema", "Points") ||
                root.GetProperty("Points").ValueKind != JsonValueKind.Array ||
                root.GetProperty("Points").GetArrayLength() > Limit)
                return new("Unsupported history schema", null);
            foreach (var row in root.GetProperty("Points").EnumerateArray())
            {
                if (!ExactProperties(row, "At", "Applications", "Processes", "Tcp", "Drives"))
                    return new("Invalid observation fields", null);
                foreach (var key in new[] { "Applications", "Processes", "Tcp", "Drives" })
                    if (!ExactProperties(row.GetProperty(key), "Observed", "Complete"))
                        return new("Invalid acquisition fields", null);
            }
            var doc = JsonSerializer.Deserialize<HistoryDocument>(bytes, JsonOptions);
            if (doc is null || doc.Schema != 1 || doc.Points is null || doc.Points.Any(p => !Valid(p)))
                return new("Invalid history values or version", null);
            return new("Imported aggregate history; origin is not authenticated", doc.Points);
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException)
        { return new("Invalid history file", null); }
    }
    private static bool ExactProperties(JsonElement element, params string[] names)
    {
        if (element.ValueKind != JsonValueKind.Object) return false;
        var actual = element.EnumerateObject().Select(x => x.Name).ToArray();
        return actual.Length == names.Length && actual.ToHashSet(StringComparer.Ordinal).SetEquals(names);
    }
    private static bool LocalPath(string path, bool existing)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.Length < 4 ||
            !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' || path.AsSpan(2).Contains(':')) return false;
        var file = new FileInfo(Path.GetFullPath(path));
        var root = Path.GetPathRoot(file.FullName);
        if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed ||
            !string.Equals(file.Extension, ".json", StringComparison.OrdinalIgnoreCase)) return false;
        const FileAttributes blocked = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
        if (existing && (!file.Exists || (file.Attributes & (blocked | FileAttributes.Directory)) != 0)) return false;
        if (!existing && (file.Exists || Directory.Exists(file.FullName))) return false;
        var parent = file.Directory;
        if (parent is null || !parent.Exists) return false;
        for (var dir = parent; dir is not null; dir = dir.Parent)
            if ((dir.Attributes & blocked) != 0) return false;
        return true;
    }
    private static bool Expected(Exception e) => e is IOException or UnauthorizedAccessException or ArgumentException or
        NotSupportedException or System.Security.SecurityException;
    public static HistoryResult SaveNew(string path, IReadOnlyList<DeviceHistoryPoint> rows)
    {
        bool created = false;
        try
        {
            if (!LocalPath(path, false)) return new("Choose a new JSON file in an existing local folder; no overwrite", null);
            var bytes = Encode(rows);
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            created = true;
            output.Write(bytes);
            output.Flush(true);
            return new("Aggregate history saved to new file; no authentication signature", rows);
        }
        catch (Exception e) when (Expected(e))
        { return new(created ? "Write interrupted; new file may be incomplete" : "Cannot save history; no overwrite attempted", null); }
    }
    public static HistoryResult Load(string path)
    {
        try
        {
            if (!LocalPath(path, true)) return new("Choose an existing local JSON history file", null);
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length is <= 0 or > MaxBytes) return new("History file empty or too large", null);
            var buffer = new byte[MaxBytes + 1];
            int length = 0, n;
            while (length < buffer.Length && (n = input.Read(buffer, length, buffer.Length - length)) > 0) length += n;
            return Decode(buffer.AsSpan(0, length));
        }
        catch (Exception e) when (Expected(e)) { return new("Cannot read history", null); }
    }
}

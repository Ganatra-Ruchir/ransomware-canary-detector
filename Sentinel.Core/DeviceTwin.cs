namespace Sentinel.Core;

public sealed record TwinFrame(long Sequence, Snapshot Snapshot, IReadOnlyList<SecurityProviderEvidence> Security)
{
    public string Label => $"#{Sequence} · {Snapshot.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC";
}
public sealed record TwinComparison(string Area, string Earlier, string Later, string Evidence);

// Bounded local session only. No persistent detailed data, threat score, or causal inference.
public sealed class DeviceTwin
{
    public const int Limit = 12;
    private readonly Queue<TwinFrame> frames = new();
    private long sequence;
    public IReadOnlyList<TwinFrame> Frames => frames.Reverse().ToArray();
    public void Clear() => frames.Clear();
    public TwinFrame Observe(Snapshot snapshot, IReadOnlyList<SecurityProviderEvidence> security)
    {
        // The reader is bounded, but reject out-of-contract inputs rather than retain unbounded data.
        if (snapshot.Processes.Items.Count > 10000 || snapshot.Applications.Items.Count > 10000 ||
            snapshot.Drives.Items.Count > 10000 || snapshot.Connections.Items.Count > 10000 ||
            (snapshot.Udp?.Items.Count ?? 0) > 10000 || (snapshot.Passports?.Count ?? 0) > 10000 ||
            security.Count > 8) throw new ArgumentException("Snapshot exceeds evidence limits");
        var frame = new TwinFrame(checked(++sequence), snapshot, security.ToArray());
        if (frames.Count == Limit) frames.Dequeue();
        frames.Enqueue(frame);
        return frame;
    }
    public static IReadOnlyList<TwinComparison> Compare(TwinFrame earlier, TwinFrame later)
    {
        if (earlier.Sequence >= later.Sequence || earlier.Snapshot.CapturedAt > later.Snapshot.CapturedAt)
            throw new ArgumentException("Choose an earlier observation");
        var a = earlier.Snapshot; var b = later.Snapshot;
        var rows = new List<TwinComparison>();
        AddCount(rows,"Installed registry entries",a.Applications,b.Applications);
        AddCount(rows,"Processes",a.Processes,b.Processes);
        AddCount(rows,"TCP endpoints",a.Connections,b.Connections);
        AddCount(rows,"UDP binds",a.Udp,b.Udp);
        AddCount(rows,"Fixed drives",a.Drives,b.Drives);
        foreach (var category in new[]{"Firewall","Windows Update","Antivirus","User Account Control"})
        {
            var old = UniqueState(earlier.Security,category);
            var current = UniqueState(later.Security,category);
            rows.Add(new(category,old,current,
                old is "Unavailable" or "Unknown" || current is "Unavailable" or "Unknown"
                    ? "Coverage incomplete; no transition established"
                    : old == current ? "Same reported state" : "Reported state changed; cause not established"));
        }
        foreach (var change in SnapshotDiff.Compare(a,b).Take(500))
            rows.Add(new(change.Category,"",change.Name,$"{change.Action}: {change.Detail}"));
        if (rows.Count == 509) rows.Add(new("Coverage","","","Up to 500 detailed changes shown; additional changes may exist."));
        return rows;
    }
    private static string UniqueState(IReadOnlyList<SecurityProviderEvidence> rows,string category)
    {
        var matching = rows.Where(r=>r.Category==category).Take(2).ToArray();
        if (matching.Length != 1) return "Unknown";
        return matching[0].State is "Good (reported)" or "Not monitored" or "Needs attention" or "Snoozed" or "Unavailable"
            ? matching[0].State : "Unknown";
    }
    private static void AddCount<T>(List<TwinComparison> rows,string area,Probe<T>? a,Probe<T>? b)
    {
        static string Display(Probe<T>? p) => p is null || (!p.Complete && p.Items.Count==0) ? "Unknown" :
            p.Complete ? p.Items.Count.ToString("N0") : $"{p.Items.Count:N0}+";
        rows.Add(new(area,Display(a),Display(b),
            a is { Complete:true } && b is { Complete:true }
                ? $"Observed count delta: {b.Items.Count-a.Items.Count:+0;-0;0}; not continuous activity"
                : "Incomplete coverage; no count delta inferred"));
    }
}

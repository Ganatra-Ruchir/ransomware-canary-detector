namespace Sentinel.Core;

// Per-process instance, not an app-wide profile. No paths, addresses or contents retained.
public sealed record BehaviorSummary(int Samples, long? PeakMemoryBytes, int? PeakTcp, int? PeakUdp);
public sealed class BehaviorHistory
{
    public const int Limit = 10000;
    private Dictionary<(int Pid, DateTimeOffset Start, string Name), BehaviorSummary> previous = new();
    public int TrackedCount => previous.Count;
    public void Clear() => previous.Clear();

    // Only consecutive stable, uniquely observed identities. A missing or ambiguous
    // identity ends its history, even when absence may be due to partial acquisition.
    // Peaks are observed sample maxima, never inferred continuous usage.
    public IReadOnlyList<ProcessPassport> Observe(IReadOnlyList<ProcessPassport> rows)
    {
        var bounded = rows.Take(Limit).ToArray();
        var multiplicity = bounded.ToLookup(p => p.Pid);
        var next = new Dictionary<(int, DateTimeOffset, string), BehaviorSummary>();
        var result = new ProcessPassport[bounded.Length];
        for (int i = 0; i < bounded.Length; i++)
        {
            var p = bounded[i];
            if (rows.Count > Limit || !p.StableIdentity || p.Pid <= 0 ||
                p.StartedAt is not DateTimeOffset start || multiplicity[p.Pid].Count() != 1)
            {
                result[i] = p with { Behavior = null };
                continue;
            }
            var key = (p.Pid, start, p.Name);
            previous.TryGetValue(key, out var old);
            var summary = new BehaviorSummary(
                old is null ? 1 : old.Samples == int.MaxValue ? int.MaxValue : old.Samples + 1,
                Peak(old?.PeakMemoryBytes, p.MemoryBytes),
                (int?)Peak(old?.PeakTcp, p.ObservedTcpEndpoints),
                (int?)Peak(old?.PeakUdp, p.ObservedUdpEndpoints));
            next.Add(key, summary);
            result[i] = p with { Behavior = summary };
        }
        previous = next;
        return result;
    }
    private static long? Peak(long? prior, long? current)
    {
        if (current is < 0) current = null;
        if (!prior.HasValue) return current;
        return current.HasValue ? Math.Max(prior.Value, current.Value) : prior;
    }
}

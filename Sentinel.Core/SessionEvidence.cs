namespace Sentinel.Core;

public sealed record ProcessPassport(int Pid, string Name, DateTimeOffset? StartedAt, long? MemoryBytes,
    int? ObservedTcpEndpoints, string Evidence)
{
    public bool StableIdentity { get; init; }
    public int? ObservedUdpEndpoints { get; init; }
    public string UdpEvidence { get; init; } = "UDP not observed";
    public BehaviorSummary? Behavior { get; init; }
    public int? SessionSamples => Behavior?.Samples;
}
public sealed record TimelineEntry(DateTimeOffset CapturedAt, string Category, string Action, string Name, string Detail);

public static class PassportReader
{
    // Bracket the TCP observation with process snapshots. Only stable, unique identities
    // are correlated; the operating system does not attest executable identity.
    public static IReadOnlyList<ProcessPassport> Correlate(Probe<ProcessInfo> before,
        Probe<ConnectionInfo> network, Probe<ProcessInfo> after, Probe<UdpEndpoint>? udp = null)
    {
        var a = before.Items.ToLookup(p => p.Pid);
        var b = after.Items.ToLookup(p => p.Pid);
        var connections = network.Items.Where(c => c.OwnerPid.HasValue).ToLookup(c => c.OwnerPid!.Value);
        var fullNetwork = network.Complete && network.Items.All(c => c.OwnerPid is > 0);
        var udpOwners = (udp?.Items ?? Array.Empty<UdpEndpoint>()).Where(c => c.OwnerPid is > 0).ToLookup(c => c.OwnerPid!.Value);
        var fullUdp = udp is not null && udp.Complete && udp.Items.All(c => c.OwnerPid is > 0);
        return after.Items.Select(p =>
        {
            var prior = a[p.Pid].Take(2).ToArray();
            bool stable = p.Pid > 0 && p.StartedAt.HasValue && prior.Length == 1 &&
                b[p.Pid].Count() == 1 && prior[0].StartedAt == p.StartedAt &&
                string.Equals(prior[0].Name, p.Name, StringComparison.Ordinal);
            var observed = stable ? connections[(uint)p.Pid].Count() : 0;
            int? count = stable && (fullNetwork || observed > 0) ? observed : null;
            var observedUdp = stable ? udpOwners[(uint)p.Pid].Count() : 0;
            int? udpCount = stable && (fullUdp || observedUdp > 0) ? observedUdp : null;
            return new ProcessPassport(p.Pid, p.Name, p.StartedAt, p.MemoryBytes, count,
                !stable ? "Identity not stable across observations" :
                count.HasValue ? (fullNetwork ? "Stable identity; observed TCP endpoints; executable unverified" : "Stable identity; lower bound of TCP endpoints; coverage incomplete") :
                "Stable PID/start time; TCP coverage incomplete")
            {
                StableIdentity = stable,
                ObservedUdpEndpoints = udpCount,
                UdpEvidence = !stable ? "Unstable process identity" :
                    udpCount.HasValue ? (fullUdp ? "Observed bound UDP endpoints" : "UDP lower bound; coverage incomplete") :
                    "UDP coverage unknown"
            };
        }).ToArray();
    }
}

public sealed class SessionTimeline
{
    public const int Limit = 500;
    private readonly Queue<TimelineEntry> entries = new();
    public int Discarded { get; private set; }
    public IReadOnlyList<TimelineEntry> Entries => entries.Reverse().ToArray();
    public void Add(Snapshot? previous, Snapshot next)
    {
        Append(new(next.CapturedAt, "Snapshot", "Observed", "Device", "Manual snapshot; not continuous monitoring"));
        if (previous is null) return;
        foreach (var change in SnapshotDiff.Compare(previous, next))
            Append(new(next.CapturedAt, change.Category, change.Action, change.Name, change.Detail));
    }
    private readonly Dictionary<string,string> monitorStates = new(StringComparer.Ordinal);
    // State transitions only. Never retain selected paths or file names here.
    public bool ObserveMonitor(string area, string state, DateTimeOffset at)
    {
        if (area is not ("Canary" or "Folder" or "Periodic snapshots") ||
            state is not ("Started" or "Stopped" or "Match" or "Changed" or "Unavailable" or "Coverage incomplete"))
            throw new ArgumentException("Unsupported monitoring observation");
        if (monitorStates.TryGetValue(area,out var previous) && previous == state) return false;
        monitorStates[area] = state;
        Append(new(at.ToUniversalTime(),area,state,"Selected scope",
            "Session state observation only; cause and responsible process not established."));
        return true;
    }
    private void Append(TimelineEntry row)
    {
        if (entries.Count == Limit) { entries.Dequeue(); if (Discarded < int.MaxValue) Discarded++; }
        entries.Enqueue(row);
    }
    public void Clear() { entries.Clear(); monitorStates.Clear(); Discarded = 0; }
}

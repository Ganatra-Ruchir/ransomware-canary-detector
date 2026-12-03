namespace Sentinel.Core;
public sealed record VisualDatum(string Label,double Value,string Display);
public sealed record VisualPanel(string Title,string Detail,IReadOnlyList<VisualDatum> Rows);
public sealed record DashboardVisuals(VisualPanel Memory,VisualPanel Network,VisualPanel Storage,VisualPanel Publishers,VisualPanel Trend);
public static class DashboardProjection
{
    public static DashboardVisuals Build(Snapshot s,IReadOnlyList<DeviceHistoryPoint> history)
    {
        var memory=s.Processes.Items.Where(p=>p.MemoryBytes is >=0).OrderByDescending(p=>p.MemoryBytes).Take(5)
            .Select(p=>new VisualDatum(p.Name+" · "+p.Pid,p.MemoryBytes.GetValueOrDefault()/1048576d,$"{p.MemoryBytes.GetValueOrDefault()/1048576d:N1} MiB")).ToArray();
        var network=s.Connections.Items.GroupBy(c=>c.State).OrderByDescending(g=>g.Count()).ThenBy(g=>g.Key)
            .Take(6).Select(g=>new VisualDatum(g.Key,g.Count(),g.Count().ToString("N0"))).ToArray();
        var storage=s.Drives.Items.Where(d=>d.TotalBytes>0&&d.FreeBytes>=0&&d.FreeBytes<=d.TotalBytes).Take(5)
            .Select(d=>new VisualDatum(d.Name,100d*(d.TotalBytes-d.FreeBytes)/d.TotalBytes,
                $"{100d*(d.TotalBytes-d.FreeBytes)/d.TotalBytes:N0}% used")).ToArray();
        var publishers=s.Applications.Items.GroupBy(a=>string.IsNullOrWhiteSpace(a.Publisher)?"Unknown":a.Publisher,StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g=>g.Count()).ThenBy(g=>g.Key).Take(5).Select(g=>new VisualDatum(g.Key,g.Count(),g.Count().ToString("N0"))).ToArray();
        var trend=history.OrderBy(p=>p.At).TakeLast(12).Select(p=>new VisualDatum(p.At.ToLocalTime().ToString("HH:mm"),
            p.Tcp.Complete?p.Tcp.Observed:-1,p.Tcp.Display)).ToArray();
        return new(new("Process memory","Top observed working sets; not total RAM usage. "+Coverage(s.Processes.Complete),memory),
            new("TCP connection states","Top observed states; not traffic volume. "+Coverage(s.Connections.Complete),network),
            new("Drive capacity","Used share of each observed fixed drive. "+Coverage(s.Drives.Complete),storage),
            new("Application publishers","Top declared publishers; not verified identities. "+Coverage(s.Applications.Complete),publishers),
            new("TCP session history","Last 12 local observations; incomplete samples shown as gaps.",trend));
    }
    private static string Coverage(bool complete)=>complete?"Probe reported complete.":"Partial observation.";
}

namespace Sentinel.Core;

public sealed record IncidentContextRow(DateTimeOffset ObservedAt,string Trigger,string Context,string Guidance);

// Temporal association only: no attribution of filesystem activity to a process.
public static class IncidentContext
{
    public static IReadOnlyList<IncidentContextRow> Build(IReadOnlyList<TimelineEntry> newestFirst,int discarded)
    {
        var entries=newestFirst.Take(SessionTimeline.Limit).ToArray();
        var result=new List<IncidentContextRow>();
        for(int i=0;i<entries.Length && result.Count<50;i++)
        {
            var e=entries[i];
            if (!(e.Category=="Canary" && e.Action is "Changed" or "Unavailable") &&
                !(e.Category=="Folder" && e.Action=="Coverage incomplete")) continue;
            var nearby=entries.Where((x,j)=>j!=i && (x.CapturedAt-e.CapturedAt).Duration()<=TimeSpan.FromMinutes(2)).ToArray();
            var snapshots=nearby.Count(x=>x.Category=="Snapshot" && x.Action=="Observed");
            var gaps=nearby.Count(x=>x.Category=="Folder" && x.Action=="Coverage incomplete" ||
                x.Category=="Canary" && x.Action=="Unavailable");
            var context=$"{snapshots} snapshot observations; {gaps} other coverage warnings within ±2 minutes.";
            if(discarded>0 || newestFirst.Count>SessionTimeline.Limit) context+=" Older evidence omitted.";
            var guidance=e.Action=="Changed" ? "Review selected file and known activity; verify a separate backup. Modification does not establish ransomware." :
                "Review observation coverage and selected scope. No integrity conclusion.";
            result.Add(new(e.CapturedAt,$"{e.Category}: {e.Action}",context,guidance+" Timing alone does not establish cause or responsible process."));
        }
        return result;
    }
}

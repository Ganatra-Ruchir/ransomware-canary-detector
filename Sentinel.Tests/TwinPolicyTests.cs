using Sentinel.Core;
internal static class TwinPolicyTests
{
    public static void Run(Action<bool,string> check)
    {
        var time=DateTimeOffset.UtcNow;
        static Probe<T> P<T>(bool complete,params T[] rows)=>new(rows,"fixture",complete);
        Snapshot Sample(int minute,bool complete,int free)=>new(time.AddMinutes(minute),
            P<ProcessInfo>(complete),P<ApplicationInfo>(complete),P(true,new DriveInfoRow("C:",1000,free)),
            P<ConnectionInfo>(complete),Udp:P<UdpEndpoint>(complete));
        var twin=new DeviceTwin();
        var a=twin.Observe(Sample(0,true,120),new[]{new SecurityProviderEvidence("Antivirus","Good (reported)","fixture")});
        var b=twin.Observe(Sample(1,false,80),new[]{new SecurityProviderEvidence("Antivirus","Needs attention","fixture")});
        var changes=DeviceTwin.Compare(a,b);
        check(changes.Single(x=>x.Area=="TCP endpoints").Evidence.Contains("no count delta"),"twin suppresses delta for partial observation");
        check(changes.Single(x=>x.Area=="Antivirus").Evidence.Contains("cause not established"),"twin distinguishes reported transition from cause");
        check(changes.Single(x=>x.Area=="Firewall").Earlier=="Unknown","missing provider not assumed healthy");
        check(changes.Any(x=>x.Area=="Storage" && x.Evidence.Contains("Free space changed")),"twin includes actual storage difference");
        var c=twin.Observe(Sample(2,true,80),Array.Empty<SecurityProviderEvidence>());
        check(DeviceTwin.Compare(a,c).Single(x=>x.Area=="TCP endpoints").Evidence.Contains("delta: 0"),"complete zero delta is observable");
        bool reversed=false;try{DeviceTwin.Compare(c,a);}catch(ArgumentException){reversed=true;}
        check(reversed,"reverse comparison rejected");
        for(int i=0;i<20;i++)twin.Observe(Sample(i+3,true,80),Array.Empty<SecurityProviderEvidence>());
        check(twin.Frames.Count==DeviceTwin.Limit && twin.Frames[0].Sequence>twin.Frames[^1].Sequence,"twin bounded retention and ordering");
        twin.Clear();check(twin.Frames.Count==0,"twin clear");
        var policy=new ReviewPolicySession();
        check(!policy.CanUndo && policy.Current==ReviewPolicy.Default,"read-only default policy");
        check(!policy.Apply(new(1,100)) && policy.Current==ReviewPolicy.Default,"invalid policy rejected");
        check(policy.Apply(new(120,15)) && policy.CanUndo,"approved policy settings applied");
        check(DeviceReview.Build(Sample(0,true,120),Array.Empty<SecurityProviderEvidence>(),false,false,null,policy.Current.LowStoragePercent).Any(x=>x.Area=="Storage"),"custom threshold affects advisory");
        check(!policy.Apply(new(120,15)) && policy.CanUndo,"unchanged policy preserves undo");
        check(policy.Undo() && policy.Current==ReviewPolicy.Default && !policy.CanUndo,"undo restores previous policy exactly");
        check(!DeviceReview.Build(Sample(0,true,120),Array.Empty<SecurityProviderEvidence>(),false,false,null,policy.Current.LowStoragePercent).Any(x=>x.Area=="Storage"),"undo restores advisory behavior");
    }
}

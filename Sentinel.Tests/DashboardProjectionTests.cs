using Sentinel.Core;
internal static class DashboardProjectionTests
{
    public static void Run(Action<bool,string> check)
    {
        var now=DateTimeOffset.UtcNow;
        var s=new Snapshot(now,new(new[]{new ProcessInfo(1,"A",1048576,now),new ProcessInfo(2,"B",null,now)}, "partial",false),
            new(new[]{new ApplicationInfo("a","App","1","Publisher"),new ApplicationInfo("b","App2","2","Publisher")},"observed",true),
            new(new[]{new DriveInfoRow("C:",100,25)},"observed",true),
            new(new[]{new ConnectionInfo("local","remote","Established")},"observed",true));
        var v=DashboardProjection.Build(s,new[]{new DeviceHistoryPoint(now,new(0,true),new(0,true),new(2,false),new(0,true))});
        check(v.Memory.Rows.Count==1&&v.Memory.Rows[0].Value==1&&v.Memory.Detail.Contains("Partial"),"dashboard memory unknown omitted and partial disclosed");
        check(v.Storage.Rows.Single().Value==75,"dashboard storage used percent");
        check(v.Publishers.Rows.Single().Value==2&&v.Publishers.Detail.Contains("not verified"),"dashboard publisher counts");
        check(v.Network.Rows.Single().Value==1,"dashboard TCP states from actual rows");
        check(v.Trend.Rows.Single().Value<0,"dashboard partial history is a gap");
    }
}

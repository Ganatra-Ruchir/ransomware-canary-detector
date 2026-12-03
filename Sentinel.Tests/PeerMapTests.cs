using Sentinel.Core;
internal static class PeerMapTests
{
    public static void Run(Action<bool,string> check)
    {
        var loc=PeerMap.Parse("ip,latitude,longitude\n8.8.8.8,12.5,-30\n2606:4700::1111,0,0");
        check(loc is {Count:2},"coordinate import");
        foreach(var value in new[]{"10.0.0.1,1,2","127.0.0.1,1,2","8.8.8.8,NaN,2","8.8.8.8,91,2","192.0.2.1,1,2","2001:db8::1,1,2"})
            check(PeerMap.Parse("ip,latitude,longitude\n"+value) is null,"invalid or non-public location refused");
        check(PeerMap.Parse("ip,latitude,longitude\n8.8.8.8,1,2\n8.8.8.8,2,3") is null,"duplicate IP refused");
        var rows=new[]{new ConnectionInfo("local","8.8.8.8:443","Established"),new ConnectionInfo("local","8.8.8.8:80","Established"),
            new ConnectionInfo("local","[2606:4700::1111]:443","Established"),new ConnectionInfo("local","1.1.1.1:443","Established"),
            new ConnectionInfo("local","Not applicable","Listen")};
        var map=PeerMap.Build(new(rows,"partial",false),loc!);
        check(map.Points.Count==2&&map.MappedEndpoints==3&&map.UnmappedEndpoints==2&&!map.Complete,"only exact imported peers plotted; partial disclosed");
        check(PeerMap.Build(new(rows,"observed",true),new Dictionary<string,PeerLocation>()).Points.Count==0,"no invented locations");
    }
}

using System.Globalization;
using System.Net;
using System.Net.Sockets;
namespace Sentinel.Core;

public sealed record PeerLocation(string Address,double Latitude,double Longitude);
public sealed record MappedPeer(string Address,double Latitude,double Longitude,int ObservedEndpoints);
public sealed record PeerMapResult(IReadOnlyList<MappedPeer> Points,int UnmappedEndpoints,int MappedEndpoints,int OmittedPoints,bool Complete);
public static class PeerMap
{
    public const int MaxBytes=128*1024, MaxLocations=512, MaxPoints=100;
    // Only globally plausible unicast addresses. No DNS or network lookup.
    private static bool PublicAddress(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        if(IPAddress.IsLoopback(ip))return false;
        var b=ip.GetAddressBytes();
        if(ip.AddressFamily==AddressFamily.InterNetwork)
            return b[0] is >0 and <224 && b[0]!=10 && b[0]!=127 &&
                !(b[0]==100&&b[1]>=64&&b[1]<=127) && !(b[0]==169&&b[1]==254) &&
                !(b[0]==172&&b[1]>=16&&b[1]<=31) && !(b[0]==192&&(b[1]==168||b[1]==0||b[1]==2)) &&
                !(b[0]==198&&(b[1]==18||b[1]==19||(b[1]==51&&b[2]==100))) &&
                !(b[0]==203&&b[1]==0&&b[2]==113);
        return ip.AddressFamily==AddressFamily.InterNetworkV6 && (b[0]&0xe0)==0x20 &&
            !(b[0]==0x20&&b[1]==0x01&&b[2]==0x0d&&b[3]==0xb8) && ip.ScopeId==0;
    }
    private static string Canonical(IPAddress ip)=> (ip.IsIPv4MappedToIPv6?ip.MapToIPv4():ip).ToString();
    public static IReadOnlyDictionary<string,PeerLocation>? Parse(string csv)
    {
        if(csv.Length>MaxBytes)return null;
        var lines=csv.Replace("\r","").Split('\n',StringSplitOptions.RemoveEmptyEntries);
        if(lines.Length<2||lines.Length>MaxLocations+1||lines[0]!="ip,latitude,longitude")return null;
        var rows=new Dictionary<string,PeerLocation>(StringComparer.Ordinal);
        foreach(var line in lines.Skip(1))
        {
            var fields=line.Split(',');
            if(fields.Length!=3 || !IPAddress.TryParse(fields[0],out var ip)||!PublicAddress(ip)||
                !double.TryParse(fields[1],NumberStyles.Float,CultureInfo.InvariantCulture,out var lat)||
                !double.TryParse(fields[2],NumberStyles.Float,CultureInfo.InvariantCulture,out var lon)||
                !double.IsFinite(lat)||!double.IsFinite(lon)||lat is < -90 or >90||lon is < -180 or >180)return null;
            var key=Canonical(ip);
            if(!rows.TryAdd(key,new(key,lat,lon)))return null;
        }
        return rows;
    }
    public static PeerMapResult Build(Probe<ConnectionInfo> tcp,IReadOnlyDictionary<string,PeerLocation> locations)
    {
        var counts=new Dictionary<string,int>(StringComparer.Ordinal);int unmapped=0;
        foreach(var row in tcp.Items.Take(10000))
        {
            if(!IPEndPoint.TryParse(row.Remote,out var endpoint)||endpoint.Port==0||!PublicAddress(endpoint.Address)||
                !locations.ContainsKey(Canonical(endpoint.Address))){unmapped++;continue;}
            var key=Canonical(endpoint.Address);counts[key]=counts.GetValueOrDefault(key)+1;
        }
        var points=counts.OrderByDescending(x=>x.Value).ThenBy(x=>x.Key,StringComparer.Ordinal).Take(MaxPoints)
            .Select(x=>new MappedPeer(x.Key,locations[x.Key].Latitude,locations[x.Key].Longitude,x.Value)).ToArray();
        return new(points,unmapped,counts.Values.Sum(),Math.Max(0,counts.Count-MaxPoints),tcp.Complete&&tcp.Items.Count<=10000);
    }
}

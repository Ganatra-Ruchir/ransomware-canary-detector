using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace Sentinel.Core;

public sealed record UdpEndpoint(string Local, uint? OwnerPid);

// Windows IP Helper reports bound UDP endpoints, not remote peers or datagrams.
public static class UdpOwnerReader
{
    public const int Limit=10000, MaxBytes=4*1024*1024;
    [DllImport("iphlpapi.dll", ExactSpelling=true)]
    private static extern uint GetExtendedUdpTable(IntPtr table,ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order,uint family,int tableClass,uint reserved);

    public static Probe<UdpEndpoint> Capture()
    {
        if(!OperatingSystem.IsWindows()) return new(Array.Empty<UdpEndpoint>(),"Windows UDP owner table unavailable",false);
        try {
            var rows=new List<UdpEndpoint>();
            bool v4=ReadFamily(false,rows), v6=ReadFamily(true,rows);
            return new(rows.ToArray(),v4&&v6 ? "Windows-reported UDP bind owner PIDs; no peers or traffic observed" :
                "Partial UDP endpoint table; family or display limit",v4&&v6);
        } catch(Exception e) when(e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return new(Array.Empty<UdpEndpoint>(),"Windows UDP owner table unavailable",false); }
    }
    private static bool ReadFamily(bool ipv6,List<UdpEndpoint> rows)
    {
        uint size=0; uint family=ipv6?23u:2u;
        if(GetExtendedUdpTable(IntPtr.Zero,ref size,false,family,1,0)!=122) return false;
        for(int attempt=0;attempt<3;attempt++) {
            if(size<4 || size>MaxBytes) return false;
            uint capacity=size;
            var ptr=Marshal.AllocHGlobal((int)capacity);
            try {
                var result=GetExtendedUdpTable(ptr,ref size,false,family,1,0);
                if(result==122) continue;
                if(result!=0 || size<4 || size>capacity) return false;
                var bytes=new byte[(int)size];
                Marshal.Copy(ptr,bytes,0,bytes.Length);
                var parsed=Parse(bytes,ipv6,Limit-rows.Count);
                rows.AddRange(parsed.Items);
                return parsed.Complete;
            } finally { Marshal.FreeHGlobal(ptr); }
        }
        return false;
    }
    public static Probe<UdpEndpoint> Parse(ReadOnlySpan<byte> bytes,bool ipv6,int limit=Limit)
    {
        int width=ipv6?28:12;
        if(bytes.Length<4 || bytes.Length>MaxBytes || limit<0 || limit>Limit)
            return new(Array.Empty<UdpEndpoint>(),"Invalid UDP table",false);
        uint count=BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        if(count>(uint)((bytes.Length-4)/width))
            return new(Array.Empty<UdpEndpoint>(),"Truncated UDP table",false);
        var rows=new List<UdpEndpoint>();
        for(int i=0;i<Math.Min((int)count,limit);i++) {
            var row=bytes.Slice(4+i*width,width);
            var address=ipv6?new IPAddress(row.Slice(0,16),BinaryPrimitives.ReadUInt32BigEndian(row.Slice(16,4))):
                new IPAddress(row.Slice(0,4));
            int port=BinaryPrimitives.ReadUInt16BigEndian(row.Slice(ipv6?20:4,2));
            uint pid=BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(ipv6?24:8,4));
            rows.Add(new(new IPEndPoint(address,port).ToString(),pid==0?null:pid));
        }
        return new(rows,count<=(uint)limit?"Decoded UDP table":"UDP display limit",count<=(uint)limit);
    }
}

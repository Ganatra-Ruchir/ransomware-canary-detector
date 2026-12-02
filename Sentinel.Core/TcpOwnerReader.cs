using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Sentinel.Core;

// Windows IP Helper owner-PID tables, not packet inspection.
// https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable
public static class TcpOwnerReader
{
    private const int Limit = 10000, MaxBytes = 4 * 1024 * 1024;
    private const uint InsufficientBuffer = 122;
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, uint family, int tableClass, uint reserved);

    public static Probe<ConnectionInfo> Capture()
    {
        if (!OperatingSystem.IsWindows())
            return new(Array.Empty<ConnectionInfo>(), "Windows owner table unavailable", false);
        var rows = new List<ConnectionInfo>();
        var complete4 = ReadFamily(false, rows);
        var complete6 = ReadFamily(true, rows);
        return new(rows.ToArray(), complete4 && complete6
            ? "TCP owner PIDs reported by Windows; executable identity not verified"
            : "Partial TCP owner table; unavailable family or display limit", complete4 && complete6);
    }

    private static bool ReadFamily(bool ipv6, List<ConnectionInfo> rows)
    {
        uint size = 0;
        var family = ipv6 ? 23u : 2u;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
        if (result != InsufficientBuffer) return false;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (size < 4 || size > MaxBytes) return false;
            var capacity = size;
            var ptr = Marshal.AllocHGlobal((int)capacity);
            try
            {
                result = GetExtendedTcpTable(ptr, ref size, false, family, 5, 0);
                if (result == InsufficientBuffer) continue;
                if (result != 0 || size < 4 || size > capacity) return false;
                var bytes = new byte[(int)size];
                Marshal.Copy(ptr, bytes, 0, bytes.Length);
                var parsed = Parse(bytes, ipv6, Limit - rows.Count);
                rows.AddRange(parsed.Items);
                return parsed.Complete;
            }
            finally { Marshal.FreeHGlobal(ptr); }
        }
        return false;
    }

    // DWORD header followed by 24-byte IPv4 or 56-byte IPv6 rows.
    // Reject truncated tables before decoding any rows.
    public static Probe<ConnectionInfo> Parse(ReadOnlySpan<byte> bytes, bool ipv6, int limit = Limit)
    {
        var width = ipv6 ? 56 : 24;
        if (bytes.Length < 4 || bytes.Length > MaxBytes || limit < 0 || limit > Limit)
            return new(Array.Empty<ConnectionInfo>(), "Invalid table", false);
        var count = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        if (count > (uint)((bytes.Length - 4) / width))
            return new(Array.Empty<ConnectionInfo>(), "Truncated table", false);
        var rows = new List<ConnectionInfo>();
        for (var i = 0; i < Math.Min((int)count, limit); i++)
        {
            var row = bytes.Slice(4 + i * width, width);
            var state = (TcpState)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(ipv6 ? 48 : 0));
            var rawPid = BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(ipv6 ? 52 : 20));
            uint? pid = rawPid == 0 ? null : rawPid;
            IPAddress local, remote;
            int localPort, remotePort;
            if (ipv6)
            {
                local = new IPAddress(row.Slice(0, 16), BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16)));
                remote = new IPAddress(row.Slice(24, 16), BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(40)));
                localPort = BinaryPrimitives.ReadUInt16BigEndian(row.Slice(20));
                remotePort = BinaryPrimitives.ReadUInt16BigEndian(row.Slice(44));
            }
            else
            {
                local = new IPAddress(row.Slice(4, 4));
                remote = new IPAddress(row.Slice(12, 4));
                localPort = BinaryPrimitives.ReadUInt16BigEndian(row.Slice(8));
                remotePort = BinaryPrimitives.ReadUInt16BigEndian(row.Slice(16));
            }
            rows.Add(new(new IPEndPoint(local, localPort).ToString(),
                state == TcpState.Listen ? "Not applicable" : new IPEndPoint(remote, remotePort).ToString(),
                state.ToString(), pid));
        }
        return new(rows, count <= (uint)limit ? "Decoded table" : "Display limit reached", count <= (uint)limit);
    }
}

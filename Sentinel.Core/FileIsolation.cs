using Microsoft.Win32.SafeHandles;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace Sentinel.Core;

public sealed record IsolationResult(bool Changed, string Status, string? NewPath);

// Reversible, user-approved in-place rename only. Not an access-control sandbox.
// Hash and rename operate on the same locked file handle. Never replace a destination.
public static class FileIsolation
{
    public const string Suffix = ".sentinel-isolated";
    private const uint ReadAttributes = 0x80, GenericRead = 0x80000000, DeleteAccess = 0x10000;
    private const uint OpenExisting = 3, Reparse = 0x00200000, BackupSemantics = 0x02000000;

    public static IsolationResult Change(string path, string expectedHash, bool restore)
    {
        IsolationResult Fail(string status) => new(false, status, null);
        if (!OperatingSystem.IsWindows() || !FileIntegrity.ValidHash(expectedHash))
            return Fail("Windows and a valid expected SHA-256 are required");
        try
        {
            if (!MalwareScope.LocalPath(path)) return Fail("Only fixed local drives supported");
            var full = Path.GetFullPath(path);
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrEmpty(profile) || !Inside(full, profile) ||
                Inside(full, Path.Combine(profile, "AppData")))
                return Fail("Only user-profile files outside AppData can be isolated");
            var parent = Path.GetDirectoryName(full);
            if (parent is null || !MalwareScope.Unlinked(new DirectoryInfo(parent)))
                return Fail("Unsupported or linked folder");
            var isIsolated = full.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase);
            if (restore != isIsolated) return Fail("Select an original file for isolation or an isolated file for restoration");
            var target = restore ? full[..^Suffix.Length] : full + Suffix;
            if (string.IsNullOrWhiteSpace(Path.GetFileName(target)) || Path.GetDirectoryName(target) != parent)
                return Fail("Invalid destination");
            using var directory = CreateFileW(parent, ReadAttributes, 3, IntPtr.Zero, OpenExisting,
                Reparse | BackupSemantics, IntPtr.Zero);
            if (directory.IsInvalid || !MatchesPath(directory, parent) || !SafeAttributes(directory, true))
                return Fail("Cannot verify and hold parent directory");
            using var handle = CreateFileW(full, GenericRead | DeleteAccess, 1, IntPtr.Zero,
                OpenExisting, Reparse, IntPtr.Zero);
            if (handle.IsInvalid || !MatchesPath(handle, full) || !SafeAttributes(handle, false))
                return Fail("File unavailable, linked, locked or unsupported");
            if (!GetFileInformationByHandleEx(handle, 1, out StandardInfo info, (uint)Marshal.SizeOf<StandardInfo>()) ||
                info.NumberOfLinks != 1 || info.DeletePending != 0 || info.Directory != 0 ||
                info.EndOfFile <= 0 || info.EndOfFile > MalwareScan.MaxBytes)
                return Fail("Only single-link files of 1 byte to 8 MiB are supported");
            using var stream = new FileStream(handle, FileAccess.Read);
            var hash = FileIntegrity.HashStream(stream, MalwareScan.MaxBytes);
            if (!hash.Success || !string.Equals(hash.Sha256, expectedHash, StringComparison.OrdinalIgnoreCase))
                return Fail("File fingerprint changed; no rename attempted");
            if (!MatchesPath(handle, full) || !MatchesPath(directory, parent))
                return Fail("Path changed; no rename attempted");
            // FILE_RENAME_INFO: ReplaceIfExists=false, RootDirectory=NULL, byte length, UTF-16 absolute name.
            var name = Encoding.Unicode.GetBytes(target + "\0");
            int lengthOffset = IntPtr.Size == 8 ? 16 : 8;
            var buffer = new byte[lengthOffset + 4 + name.Length + IntPtr.Size];
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(lengthOffset, 4), name.Length - 2);
            name.CopyTo(buffer, lengthOffset + 4);
            if (!SetFileInformationByHandle(handle, 3, buffer, (uint)buffer.Length))
                return Fail("Rename refused by Windows; no overwrite attempted (error " + Marshal.GetLastWin32Error() + ")");
            return new(true, restore ? "Original name restored; safety not established" :
                "Renamed for manual isolation; file remains accessible and must not be opened", target);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException)
        { return Fail("Isolation unavailable; inspect original and intended path before retrying"); }
    }

    private static bool Inside(string path, string root) =>
        path.StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar,
            StringComparison.OrdinalIgnoreCase);
    private static bool MatchesPath(SafeFileHandle handle, string expected)
    {
        var name = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(handle, name, (uint)name.Capacity, 0);
        if (n == 0 || n >= name.Capacity) return false;
        var value = name.ToString();
        return value.StartsWith(@"\\?\", StringComparison.Ordinal) &&
            string.Equals(value[4..], expected, StringComparison.OrdinalIgnoreCase);
    }
    private static bool SafeAttributes(SafeFileHandle handle, bool directory)
    {
        if (!GetFileInformationByHandleEx(handle, 9, out TagInfo info, (uint)Marshal.SizeOf<TagInfo>())) return false;
        var attrs = (FileAttributes)info.Attributes;
        return (attrs & (MalwareScope.Excluded | FileAttributes.System)) == 0 &&
            ((attrs & FileAttributes.Directory) != 0) == directory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StandardInfo { public long AllocationSize, EndOfFile; public uint NumberOfLinks; public byte DeletePending, Directory; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TagInfo { public uint Attributes, ReparseTag; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out StandardInfo info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out TagInfo info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] buffer, uint size);
}

using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sentinel.Core;

public sealed record ProcessImageEvidence(string Status, string? ImagePath, DateTimeOffset? StartedAt);
public sealed record ExecutableEvidence(ProcessImageEvidence Identity, FileFingerprint? Fingerprint, SignatureEvidence? Signature);

public static class ProcessImageReview
{
    private const uint QueryLimitedInformation = 0x1000;
    private const int PathLimit = 32768;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime { public uint Low, High; }

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out NativeFileTime creation, out NativeFileTime exit,
        out NativeFileTime kernel, out NativeFileTime user);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder name, ref uint size);

    public static ProcessImageEvidence Resolve(int pid, DateTimeOffset? expectedStart)
    {
        if (!OperatingSystem.IsWindows()) return new("Windows process image query unavailable", null, null);
        if (pid <= 0 || !expectedStart.HasValue) return new("Known positive PID and creation time required", null, null);
        try
        {
            // Same handle for creation time and path: never match only on PID.
            using var process = OpenProcess(QueryLimitedInformation, false, (uint)pid);
            if (process.IsInvalid || !GetProcessTimes(process, out var creation, out _, out _, out _))
                return new("Process unavailable or access denied", null, null);
            var ticks = ((ulong)creation.High << 32) | creation.Low;
            if (ticks > long.MaxValue) return new("Creation time unavailable", null, null);
            var actual = new DateTimeOffset(DateTime.FromFileTimeUtc((long)ticks));
            if (actual != expectedStart.Value)
                return new("Process identity changed; refresh snapshot", null, actual);
            var name = new StringBuilder(PathLimit);
            uint size = PathLimit;
            if (!QueryFullProcessImageNameW(process, 0, name, ref size) || size == 0 || size >= PathLimit || name.Length != size)
                return new("Executable path unavailable", null, actual);
            return new("Windows reported executable path for matching process identity", name.ToString(), actual);
        }
        catch (Exception e) when (e is ArgumentException or DllNotFoundException or EntryPointNotFoundException or
            System.ComponentModel.Win32Exception or UnauthorizedAccessException)
        { return new("Process image query failed", null, null); }
    }

    public static ExecutableEvidence Inspect(int pid, DateTimeOffset? expectedStart)
    {
        var identity = Resolve(pid, expectedStart);
        if (identity.ImagePath is not string path) return new(identity, null, null);
        var fingerprint = FileIntegrity.ReviewSelectedFile(path);
        // A file on disk is not an attestation of the loaded process image.
        var signature = fingerprint.Success ? SignatureReview.VerifySelectedFile(path) : null;
        if (signature is not null)
        {
            var after = FileIntegrity.ReviewSelectedFile(path);
            if (!after.Success || after.Sha256 != fingerprint.Sha256 || after.Bytes != fingerprint.Bytes)
                return new(identity with { Status = "Image path reported; disk file changed during review" }, null, null);
        }
        return new(identity, fingerprint, signature);
    }
}

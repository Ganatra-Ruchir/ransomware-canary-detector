using System.Runtime.InteropServices;

namespace Sentinel.Core;

public sealed record SignatureEvidence(string Status, string Detail, int? NativeCode);

// Local embedded Authenticode policy verification only; no online revocation or catalog search.
public static class SignatureReview
{
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile
    {
        public uint Size;
        public IntPtr Path, Handle, KnownSubject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallback, SipClient;
        public uint UiChoice, RevocationChecks, UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData, Url;
        public uint ProviderFlags, UiContext;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

    public static SignatureEvidence Interpret(int code) => code switch
    {
        0 => new("Windows policy accepted", "Embedded signature accepted under local cached policy. Live revocation and file safety are not established.", code),
        unchecked((int)0x800B0100) => new("No embedded signature found", "Catalog signatures were not searched; unsigned is not a malware verdict.", code),
        unchecked((int)0x80096010) => new("Signature digest mismatch", "Windows reported a bad digest. Review the source; do not assume malicious intent.", code),
        _ => new("Not verified", $"Windows trust status 0x{unchecked((uint)code):X8}; local trust or signature validation unavailable or rejected.", code)
    };
    private static SignatureEvidence Unknown(string detail) => new("Unavailable", detail, null);

    public static SignatureEvidence VerifySelectedFile(string path)
    {
        if (!OperatingSystem.IsWindows()) return Unknown("Windows trust API unavailable");
        try
        {
            var ext = Path.GetExtension(path);
            if (!string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase))
                return Unknown("Select a local EXE or DLL");
            var initial = FileIntegrity.ReviewSelectedFile(path);
            if (!initial.Success) return Unknown(initial.Status);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var locked = FileIntegrity.HashStream(stream);
            if (!locked.Success || locked.Sha256 != initial.Sha256)
                return Unknown("File changed before signature review");
            stream.Position = 0;
            var name = Marshal.StringToHGlobalUni(path);
            var filePtr = IntPtr.Zero;
            try
            {
                var file = new TrustFile { Size = (uint)Marshal.SizeOf<TrustFile>(), Path = name,
                    Handle = stream.SafeFileHandle.DangerousGetHandle(), KnownSubject = IntPtr.Zero };
                filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>());
                Marshal.StructureToPtr(file, filePtr, false);
                var data = new TrustData { Size = (uint)Marshal.SizeOf<TrustData>(), PolicyCallback = IntPtr.Zero,
                    SipClient = IntPtr.Zero, UiChoice = 2, RevocationChecks = 0, UnionChoice = 1,
                    File = filePtr, StateAction = 1, StateData = IntPtr.Zero, Url = IntPtr.Zero,
                    ProviderFlags = 0x1000 | 0x2000, UiContext = 0, SignatureSettings = IntPtr.Zero };
                var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
                int code;
                try { code = WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
                finally
                {
                    if (data.StateData != IntPtr.Zero)
                    {
                        data.StateAction = 2;
                        _ = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                    }
                }
                return Interpret(code);
            }
            finally
            {
                if (filePtr != IntPtr.Zero) Marshal.FreeHGlobal(filePtr);
                Marshal.FreeHGlobal(name);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException or DllNotFoundException or EntryPointNotFoundException)
        { return Unknown("File or Windows trust provider unavailable"); }
    }
}

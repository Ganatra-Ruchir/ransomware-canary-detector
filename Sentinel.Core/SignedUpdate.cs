using System.Security.Cryptography;
using System.Text.Json;
namespace Sentinel.Core;

// Detached signature over exact manifest bytes. Trust key must be provisioned independently.
// No download, execution, or trust-on-first-use.
public sealed record VerifiedUpdate(Version Version, long Bytes, string Sha256);
public static class SignedUpdate
{
    public const int ManifestLimit=8192;
    public const long PackageLimit=512L*1024*1024;
    public static VerifiedUpdate? Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> trustedPublicKey, Version installed)
    {
        return VerifyVersion(manifest,signature,trustedPublicKey,installed,false);
    }

    // A rollback reference must describe exactly the currently installed version.
    // It does not authorize installing an arbitrary older release.
    public static VerifiedUpdate? VerifyRollbackReference(ReadOnlySpan<byte> manifest,ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> trustedPublicKey,Version installed) =>
        VerifyVersion(manifest,signature,trustedPublicKey,installed,true);

    private static VerifiedUpdate? VerifyVersion(ReadOnlySpan<byte> manifest,ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> trustedPublicKey,Version installed,bool rollbackReference)
    {
        if(manifest.Length is 0 or > ManifestLimit || signature.Length!=64 ||
            trustedPublicKey.Length is 0 or >1024) return null;
        try {
            using var key=ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(trustedPublicKey,out int consumed);
            if(consumed!=trustedPublicKey.Length || key.KeySize!=256 ||
                !key.VerifyData(manifest,signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return null;
            using var doc=JsonDocument.Parse(manifest.ToArray(),new JsonDocumentOptions{MaxDepth=4});
            var root=doc.RootElement;
            if(root.ValueKind!=JsonValueKind.Object) return null;
            var names=new HashSet<string>(StringComparer.Ordinal);
            foreach(var p in root.EnumerateObject())
                if(!names.Add(p.Name) || p.Name is not ("schema" or "product" or "version" or "bytes" or "sha256")) return null;
            if(names.Count!=5 || root.GetProperty("schema").GetInt32()!=1 ||
                root.GetProperty("product").GetString()!="SentinelPC-Windows-x64") return null;
            var tag=root.GetProperty("version").GetString();
            if(tag is null || tag.Length>32 || !Version.TryParse(tag,out var version) ||
                version.Build<0 || version.Revision!=-1 || tag!=version.ToString(3) ||
                (rollbackReference ? version!=new Version(installed.Major,installed.Minor,Math.Max(0,installed.Build)) :
                    version<=new Version(installed.Major,installed.Minor,Math.Max(0,installed.Build)))) return null;
            long size=root.GetProperty("bytes").GetInt64();
            var hash=root.GetProperty("sha256").GetString();
            if(size<=0 || size>PackageLimit || hash is null || hash.Length!=64 || !hash.All(Uri.IsHexDigit)) return null;
            return new(version,size,hash.ToUpperInvariant());
        } catch(Exception e) when(e is CryptographicException or JsonException or InvalidOperationException or FormatException or ArgumentException or OverflowException) { return null; }
    }
    // Verifies a caller-selected stream; no filesystem writes. Does not authorize execution.
    public static async Task<bool> MatchesPackageAsync(VerifiedUpdate update,Stream package,CancellationToken token=default)
    {
        if(update.Bytes<=0 || update.Bytes>PackageLimit || update.Sha256.Length!=64 || !update.Sha256.All(Uri.IsHexDigit)) return false;
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer=new byte[65536]; long total=0;
        try {
            while(true) {
                int n=await package.ReadAsync(buffer.AsMemory(0,(int)Math.Min(buffer.Length,update.Bytes-total+1)),token);
                if(n==0) break;
                total+=n;
                if(total>update.Bytes) return false;
                hash.AppendData(buffer,0,n);
            }
            return total==update.Bytes && CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(),Convert.FromHexString(update.Sha256));
        } catch(Exception e) when(e is IOException or OperationCanceledException or NotSupportedException or ObjectDisposedException) { return false; }
    }
}

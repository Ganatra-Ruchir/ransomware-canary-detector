namespace Sentinel.Core;

// Session-only, independently provisioned key. No network, no unsigned fallback.
public sealed class LocalHashFeed
{
    private readonly byte[] key;
    public LocalHashFeed(byte[] publicKey, VerifiedHashPack initial)
    {
        if (publicKey.Length is 0 or >1024 ||
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(publicKey)) != initial.KeyId)
            throw new ArgumentException("Key differs from initial pack");
        key = publicKey.ToArray(); Active = initial;
    }
    public VerifiedHashPack Active { get; private set; }
    public bool Refresh(byte[] candidate, DateTimeOffset now)
    {
        var next = MalwareHashPack.Verify(candidate, key, now, Active.Version);
        if (next is null) return false;
        Active = next; return true;
    }
}

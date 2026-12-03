using System.Security.Cryptography;
using System.Buffers.Binary;
namespace Sentinel.Core;

public sealed record RecoveryTransfer(bool Verified,string Status);
public sealed record ProtectedIsolation(bool CopyVerified,bool Renamed,string Status,string? IsolatedPath);

public static class EncryptedRecovery
{
    public const string Extension = ".sentinel-vault";
    public const int Header = 40, Tag = 16, Iterations = 600000, MaxContainer = MalwareScan.MaxBytes + Header + Tag;
    public static byte[] Seal(byte[] data, string passphrase)
    {
        if (data.Length is 0 or > MalwareScan.MaxBytes || !ValidPassword(passphrase)) throw new ArgumentException("Invalid data or passphrase");
        var output = new byte[Header + data.Length + Tag];
        "SPCV0001"u8.CopyTo(output);
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(8,4), data.Length);
        RandomNumberGenerator.Fill(output.AsSpan(12,28)); // salt 16, nonce 12
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, output.AsSpan(12,16), Iterations, HashAlgorithmName.SHA256, 32);
        try
        {
            using var aes = new AesGcm(key, Tag);
            aes.Encrypt(output.AsSpan(28,12), data, output.AsSpan(Header,data.Length), output.AsSpan(Header+data.Length,Tag), output.AsSpan(0,Header));
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    public static byte[]? Open(byte[] container, string passphrase)
    {
        if (!ValidPassword(passphrase) || container.Length <= Header + Tag || container.Length > MaxContainer ||
            !container.AsSpan(0,8).SequenceEqual("SPCV0001"u8)) return null;
        int n = BinaryPrimitives.ReadInt32LittleEndian(container.AsSpan(8,4));
        if (n <= 0 || n > MalwareScan.MaxBytes || container.Length != Header + n + Tag) return null;
        var data = new byte[n];
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, container.AsSpan(12,16), Iterations, HashAlgorithmName.SHA256, 32);
        try
        {
            using var aes = new AesGcm(key, Tag);
            aes.Decrypt(container.AsSpan(28,12), container.AsSpan(Header,n), container.AsSpan(Header+n,Tag), data, container.AsSpan(0,Header));
            return data;
        }
        catch (CryptographicException) { CryptographicOperations.ZeroMemory(data); return null; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    private static bool ValidPassword(string value) => value.Length is >= 12 and <= 128;

    private static byte[]? Read(string path, int limit)
    {
        if (!MalwareScope.LocalPath(path)) return null;
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & (MalwareScope.Excluded | FileAttributes.Directory)) != 0 ||
            !MalwareScope.Unlinked(file.Directory)) return null;
        using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length <= 0 || stream.Length > limit) return null;
        var data = new byte[(int)stream.Length];
        try { stream.ReadExactly(data); if (stream.ReadByte() == -1) return data; }
        catch { CryptographicOperations.ZeroMemory(data); throw; }
        CryptographicOperations.ZeroMemory(data); return null;
    }

    public static string Transfer(string source, string destination, string passphrase, string expectedHash, bool restore) =>
        TransferDetailed(source,destination,passphrase,expectedHash,restore).Status;

    public static RecoveryTransfer TransferDetailed(string source, string destination, string passphrase, string expectedHash, bool restore)
    {
        if (!OperatingSystem.IsWindows() || !ValidPassword(passphrase) || !FileIntegrity.ValidHash(expectedHash))
            return new(false,"Valid SHA-256 and passphrase (12–128 characters) required.");
        byte[]? input = null, output = null, verified = null;
        bool created = false;
        try
        {
            if (!MalwareScope.LocalPath(destination) || !MalwareScope.Unlinked(new FileInfo(destination).Directory))
                return new(false,"Choose a new file in an existing unlinked local folder.");
            if (!restore && !destination.EndsWith(Extension, StringComparison.OrdinalIgnoreCase)) return new(false,"Use the vault extension.");
            // Restores are non-executable names only; the user must separately decide whether to rename.
            if (restore && !destination.EndsWith(".sentinel-restored", StringComparison.OrdinalIgnoreCase))
                return new(false,"Restore only to a new .sentinel-restored file.");
            input = Read(source, restore ? MaxContainer : MalwareScan.MaxBytes);
            if (input is null) return new(false,"Source unavailable or exceeds limit.");
            if (restore)
            {
                output = Open(input, passphrase);
                if (output is null) return new(false,"Vault authentication failed. Nothing written.");
            }
            else
            {
                if (!HashMatches(input, expectedHash)) return new(false,"Source changed; nothing written.");
                output = Seal(input, passphrase);
                verified = Open(output, passphrase);
                if (verified is null || !HashMatches(verified, expectedHash)) return new(false,"Encryption self-check failed.");
            }
            if (restore && !HashMatches(output, expectedHash)) return new(false,"Original fingerprint mismatch. Nothing written.");
            using var stream = new FileStream(destination, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            created = true;
            stream.Write(output); stream.Flush(true); stream.Position = 0;
            var diskHash = SHA256.HashData(stream);
            if (!CryptographicOperations.FixedTimeEquals(diskHash, SHA256.HashData(output)))
                return new(false,"New output verification failed. Inspect it manually; source retained.");
            return new(true,restore ? "Authenticated bytes restored to new non-executable name; original vault retained." :
                "Encrypted recovery copy verified; original source retained. Not execution blocking.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or System.Security.SecurityException or CryptographicException)
        { return new(false,created ? "New output may be incomplete; source retained." : "Operation refused or failed; no overwrite attempted."); }
        finally
        {
            if (input is not null) CryptographicOperations.ZeroMemory(input);
            if (output is not null) CryptographicOperations.ZeroMemory(output);
            if (verified is not null) CryptographicOperations.ZeroMemory(verified);
        }
    }
    // The caller must explicitly approve both operations. No deletion or overwrite.
    public static ProtectedIsolation CopyAndIsolate(string source,string destination,string passphrase,string expectedHash)
    {
        var copy=TransferDetailed(source,destination,passphrase,expectedHash,false);
        if(!copy.Verified)return new(false,false,copy.Status+" No isolation attempted.",null);
        var rename=FileIsolation.Change(source,expectedHash,false);
        return new(true,rename.Changed,"Encrypted copy verified and retained. "+rename.Status,rename.NewPath);
    }
    private static bool HashMatches(byte[] data, string hash) =>
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(data), Convert.FromHexString(hash));
}

using System.Security.Cryptography;
using System.Text.Json;
using Sentinel.Core;

internal static class AntivirusExpansionTests
{
    public static void Run(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var hash = new string('A', 64);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = key.ExportSubjectPublicKeyInfo();
        byte[] MakePack(int version, DateTimeOffset expires, string[] hashes)
        {
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { schema = 1, product = "SentinelPC-HashPack", version, expires, hashes });
            var signature = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return JsonSerializer.SerializeToUtf8Bytes(new { payload, signature });
        }
        var raw = MakePack(2, now.AddDays(2), new[] { hash });
        var pack = MalwareHashPack.Verify(raw, publicKey, now);
        check(pack is { Count: 1, Version: 2 } && pack.Contains(hash.ToLowerInvariant(), now), "signed hash pack verifies and matches case-insensitively");
        check(pack is not null && !pack.Contains(hash, now.AddDays(3)), "expired pack cannot match");
        check(MalwareHashPack.Verify(raw, publicKey, now, 2) is null, "same version rejected");
        check(MalwareHashPack.Verify(MakePack(1, now.AddDays(-1), new[] { hash }), publicKey, now) is null, "expired pack rejected");
        check(MalwareHashPack.Verify(MakePack(1, now.AddDays(91), new[] { hash }), publicKey, now) is null, "overlong expiry rejected");
        check(MalwareHashPack.Verify(MakePack(1, now.AddDays(1), new[] { hash, hash }), publicKey, now) is null, "duplicate hashes rejected");
        check(MalwareHashPack.Verify(MakePack(1, now.AddDays(1), new[] { "bad" }), publicKey, now) is null, "invalid hash rejected");
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        check(MalwareHashPack.Verify(raw, other.ExportSubjectPublicKeyInfo(), now) is null, "wrong signing key rejected");
        using var envelope = JsonDocument.Parse(raw);
        var payload = envelope.RootElement.GetProperty("payload").GetBytesFromBase64();
        payload[0] ^= 1;
        var altered = JsonSerializer.SerializeToUtf8Bytes(new { payload, signature = envelope.RootElement.GetProperty("signature").GetBytesFromBase64() });
        check(MalwareHashPack.Verify(altered, publicKey, now) is null, "tampered payload rejected");
        check(LocalFileIndicators.Review(new byte[] { 77, 90 }, "report.pdf").Contains("MZ"), "header advisory");
        check(LocalFileIndicators.Review(new byte[] { 1 }, "report.pdf.exe").Contains("double extension"), "double extension advisory");
        check(LocalFileIndicators.Review(new byte[] { 1 }, "report.pdf") == "", "ordinary filename not flagged");
        if (!OperatingSystem.IsWindows())
        {
            check(MalwareScope.Collect("example", true).Partial, "non-Windows folder scope unavailable");
            check(!FileIsolation.Change("example", hash, false).Changed, "non-Windows isolation unavailable");
            return;
        }
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var root = Path.Combine(profile, "sentinel-antivirus-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var file = Path.Combine(root, "example.txt");
            File.WriteAllText(file, "abc");
            var actual = FileIntegrity.ReviewSelectedFile(file).Sha256!;
            var signed = MalwareHashPack.Verify(MakePack(3, now.AddDays(1), new[] { actual }), publicKey, now);
            var noHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            check(MalwareScan.ScanSelectedFile(file, noHashes, false).Status == "No local match", "native provider disabled for local scan");
            check(MalwareScan.ScanSelectedFile(file, noHashes, false, signed).Status == "Signed hash match", "local signed pack match on real file");
            var nested = Directory.CreateDirectory(Path.Combine(root, "nested"));
            File.WriteAllText(Path.Combine(nested.FullName, "nested.txt"), "abc");
            check(MalwareScope.Collect(root, false).Paths.Count == 1, "nonrecursive scope");
            check(MalwareScope.Collect(root, true).Paths.Count == 2, "bounded recursive scope");
            using (var cancel = new CancellationTokenSource()) { cancel.Cancel(); check(MalwareScope.Collect(root, true, cancel.Token).Partial, "cancelled scope not complete"); }
            using (var watcher = new MalwareWatchSession(root))
            {
                var watched = Path.Combine(root, "watched.txt");
                File.WriteAllText(watched, "benign event fixture");
                bool observed = SpinWait.SpinUntil(() => watcher.Drain().Paths.Contains(watched, StringComparer.OrdinalIgnoreCase), 5000);
                check(observed, "real Windows selected-folder change queued");
                watcher.Dispose();
                check(watcher.Drain().Paths.Count == 0, "stopped watch drains no files");
            }
            var blocked = file + FileIsolation.Suffix;
            File.WriteAllText(blocked, "existing");
            check(!FileIsolation.Change(file, actual, false).Changed && File.ReadAllText(blocked) == "existing", "isolation never overwrites");
            File.Delete(blocked);
            check(!FileIsolation.Change(file, hash, false).Changed && File.Exists(file), "stale hash refuses rename");
            var move = FileIsolation.Change(file, actual, false);
            check(move.Changed && move.NewPath == blocked && !File.Exists(file) && File.ReadAllText(blocked) == "abc", "Windows locked-handle isolation rename");
            File.WriteAllText(file, "new original");
            check(!FileIsolation.Change(blocked, actual, true).Changed && File.ReadAllText(file) == "new original", "restore never overwrites");
            File.Delete(file);
            check(FileIsolation.Change(blocked, actual, true).Changed && File.ReadAllText(file) == "abc" && !File.Exists(blocked), "Windows reversible restoration");
            for (int i = 0; i < 40; i++) File.WriteAllText(Path.Combine(root, "fixture-" + i + ".txt"), "x");
            var limited = MalwareScope.Collect(root, true);
            check(limited.Partial && limited.Paths.Count == MalwareScope.MaxFiles, "folder file cap reported partial");
        }
        finally { Directory.Delete(root, true); }
    }
}

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel.Core;

public sealed record BackupFingerprint(string Name, string Sha256);
public sealed record BackupManifestDocument(int Schema, DateTimeOffset CreatedAt, BackupFingerprint[] Files);
public sealed record ManifestResult(string Status, BackupManifestDocument? Manifest);
public sealed record ManifestCheck(string Name, string Status, bool Match);
public sealed record ManifestVerification(string Status, IReadOnlyList<ManifestCheck> Files);

// Unauthenticated local reference fingerprints, not an attestation or full backup.
public static class BackupManifest
{
    public const int MaxBytes = 64 * 1024;
    private static readonly JsonSerializerOptions Options = new()
    { MaxDepth = 5, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, WriteIndented = true };
    private static bool ValidName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 255 ||
            name.EndsWith('.') || name.EndsWith(' ') || name != name.Trim() ||
            name.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c))) return false;
        var stem = name.Split('.')[0].ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") &&
            !(stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                "123456789¹²³".Contains(stem[3]));
    }
    private static bool Valid(BackupManifestDocument? doc) => doc is not null && doc.Schema == 1 &&
        doc.CreatedAt.Offset == TimeSpan.Zero && doc.CreatedAt.Year >= 2000 &&
        doc.CreatedAt <= DateTimeOffset.UtcNow.AddMinutes(5) &&
        doc.Files is { Length: >= 1 and <= BatchRecovery.MaxFiles } &&
        doc.Files.All(f => f is not null && ValidName(f.Name) && FileIntegrity.ValidHash(f.Sha256)) &&
        doc.Files.Select(f => f.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == doc.Files.Length;

    public static ManifestResult FromCompleteBatch(BatchCopyResult result, int requested)
    {
        if (requested is < 1 or > BatchRecovery.MaxFiles || result.Files.Count != requested ||
            result.Files.Any(f => !f.Created || !f.Verified || !FileIntegrity.ValidHash(f.Sha256)))
            return new("Only a completely verified batch can be recorded", null);
        var doc = new BackupManifestDocument(1, DateTimeOffset.UtcNow,
            result.Files.Select(f => new BackupFingerprint(f.Name, f.Sha256!)).ToArray());
        return Valid(doc) ? new("All selected fingerprints recorded; reference is not authenticated", doc) :
            new("Unsupported names or fingerprints", null);
    }

    public static byte[] Encode(BackupManifestDocument doc)
    {
        if (!Valid(doc)) throw new ArgumentException("Invalid backup manifest");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(doc, Options);
        if (bytes.Length > MaxBytes) throw new ArgumentException("Manifest too large");
        return bytes;
    }
    private static bool Exact(JsonElement value, params string[] expected)
    {
        if (value.ValueKind != JsonValueKind.Object) return false;
        var names = value.EnumerateObject().Select(p => p.Name).ToArray();
        return names.Length == expected.Length && names.ToHashSet(StringComparer.Ordinal).SetEquals(expected);
    }
    public static ManifestResult Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is <= 0 or > MaxBytes) return new("Manifest empty or too large", null);
        try
        {
            using var json = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 5 });
            var root = json.RootElement;
            if (!Exact(root, "Schema", "CreatedAt", "Files") ||
                root.GetProperty("Files").ValueKind != JsonValueKind.Array ||
                root.GetProperty("Files").GetArrayLength() is < 1 or > BatchRecovery.MaxFiles ||
                root.GetProperty("Files").EnumerateArray().Any(f => !Exact(f, "Name", "Sha256")))
                return new("Invalid manifest structure", null);
            var doc = JsonSerializer.Deserialize<BackupManifestDocument>(bytes, Options);
            return Valid(doc) ? new("Reference loaded; origin is not authenticated", doc) :
                new("Invalid manifest values or version", null);
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException)
        { return new("Invalid manifest JSON", null); }
    }
    private static bool LocalJson(string path, bool existing)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.Length < 4 ||
            !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' || path.AsSpan(2).Contains(':')) return false;
        var file = new FileInfo(Path.GetFullPath(path));
        var root = Path.GetPathRoot(file.FullName);
        if (root is null || new DriveInfo(root).DriveType != DriveType.Fixed || !ValidName(file.Name) ||
            !string.Equals(file.Extension, ".json", StringComparison.OrdinalIgnoreCase)) return false;
        const FileAttributes blocked = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device;
        if (existing && (!file.Exists || (file.Attributes & (blocked | FileAttributes.Directory)) != 0)) return false;
        if (!existing && (file.Exists || Directory.Exists(file.FullName))) return false;
        var parent = file.Directory;
        if (parent is null || !parent.Exists) return false;
        for (var dir = parent; dir is not null; dir = dir.Parent)
            if ((dir.Attributes & blocked) != 0) return false;
        return true;
    }
    private static bool Expected(Exception e) => e is IOException or UnauthorizedAccessException or ArgumentException
        or NotSupportedException or System.Security.SecurityException;
    public static ManifestResult SaveNew(string path, BackupManifestDocument doc)
    {
        bool created = false;
        try
        {
            if (!LocalJson(path, false)) return new("Choose a new local JSON file; no overwrite", null);
            var bytes = Encode(doc);
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            created = true;
            output.Write(bytes);
            output.Flush(true);
            return new("Reference saved; keep a trusted separate copy", doc);
        }
        catch (Exception e) when (Expected(e))
        { return new(created ? "Write interrupted; new file retained" : "Manifest not saved; no overwrite", null); }
    }
    public static ManifestResult Load(string path)
    {
        try
        {
            if (!LocalJson(path, true)) return new("Choose an existing local JSON reference file", null);
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length is <= 0 or > MaxBytes) return new("Manifest empty or too large", null);
            var buffer = new byte[MaxBytes + 1];
            int length = 0, n;
            while (length < buffer.Length && (n = input.Read(buffer, length, buffer.Length - length)) > 0) length += n;
            return Decode(buffer.AsSpan(0, length));
        }
        catch (Exception e) when (Expected(e)) { return new("Manifest unavailable", null); }
    }
    // No manifest path is followed. Only explicitly selected files are read.
    public static ManifestVerification Verify(BackupManifestDocument doc, IReadOnlyList<string> selected,
        CancellationToken cancellation = default)
    {
        if (!Valid(doc) || selected.Count is < 1 or > BatchRecovery.MaxFiles)
            return new("Invalid manifest or selection", Array.Empty<ManifestCheck>());
        var names = selected.Select(Path.GetFileName).ToArray();
        if (names.Any(n => !ValidName(n)) || names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
            return new("Duplicate or unsupported selected names", Array.Empty<ManifestCheck>());
        var byName = selected.ToDictionary(p => Path.GetFileName(p)!, StringComparer.OrdinalIgnoreCase);
        var rows = new List<ManifestCheck>();
        foreach (var item in doc.Files)
        {
            if (cancellation.IsCancellationRequested) return new("Cancelled; remaining files unchecked", rows);
            if (!byName.Remove(item.Name, out var path))
            { rows.Add(new(item.Name, "Not selected; unchecked", false)); continue; }
            var fingerprint = FileIntegrity.ReviewSelectedFile(path);
            bool match = fingerprint.Success && string.Equals(fingerprint.Sha256, item.Sha256, StringComparison.OrdinalIgnoreCase);
            rows.Add(new(item.Name, match ? "Matches recorded SHA-256" :
                fingerprint.Success ? "Fingerprint differs" : fingerprint.Status, match));
        }
        foreach (var extra in byName.Keys) rows.Add(new(extra, "Not in manifest; not read", false));
        return new(rows.All(f => f.Match) ? "All reference files match selected bytes; origin not authenticated" :
            "Not all reference files matched; review before restore", rows);
    }
}

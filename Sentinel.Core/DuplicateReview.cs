namespace Sentinel.Core;

public sealed record DuplicateRow(string Name, long? Bytes, string? Sha256, string Status, int MatchingSelectedFiles);
public sealed record DuplicateResult(string Status, IReadOnlyList<DuplicateRow> Rows);

public static class DuplicateReview
{
    public const int MaxFiles = 16;
    public const long MaxFileBytes = 16 * 1024 * 1024;

    // Explicit file selection only, bounded hashing, never delete or claim reclaimable disk space.
    public static DuplicateResult Inspect(IReadOnlyList<string> paths, CancellationToken token = default)
    {
        if (!OperatingSystem.IsWindows()) return new("Windows local file review unavailable", Array.Empty<DuplicateRow>());
        if (paths.Count is < 2 or > MaxFiles) return new("Choose 2 to 16 files", Array.Empty<DuplicateRow>());
        try
        {
            var full = paths.Select(Path.GetFullPath).ToArray();
            if (full.Distinct(StringComparer.OrdinalIgnoreCase).Count() != full.Length)
                return new("Select distinct paths", Array.Empty<DuplicateRow>());
            var rows = new List<DuplicateRow>();
            foreach (var path in paths)
            {
                if (token.IsCancellationRequested) return new("Cancelled; no comparison conclusion", Array.Empty<DuplicateRow>());
                var result = FileIntegrity.ReviewSelectedFile(path, MaxFileBytes);
                rows.Add(new(Path.GetFileName(path), result.Bytes, result.Sha256, result.Status, 0));
            }
            return Group(rows);
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
        { return new("Invalid or unavailable selected paths", Array.Empty<DuplicateRow>()); }
    }

    public static DuplicateResult Group(IReadOnlyList<DuplicateRow> rows)
    {
        if (rows.Count > MaxFiles) throw new ArgumentException("Too many selected rows");
        bool Valid(DuplicateRow row) => FileIntegrity.ValidHash(row.Sha256) &&
            row.Bytes is >= 0 and <= MaxFileBytes;
        var groups = rows.Where(Valid).GroupBy(row => (row.Bytes, Hash: row.Sha256!.ToUpperInvariant()))
            .ToDictionary(g => g.Key, g => g.Count());
        var reviewed = rows.Select(row => row with {
            MatchingSelectedFiles = Valid(row) ? groups[(row.Bytes, row.Sha256!.ToUpperInvariant())] - 1 : 0
        }).ToArray();
        return new(rows.All(Valid) ? "Selected fingerprints compared; no deletion or reclaimable-space claim" :
            "Partial comparison; unavailable files are not counted as matches", reviewed);
    }
}

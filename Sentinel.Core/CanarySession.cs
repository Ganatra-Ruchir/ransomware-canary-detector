namespace Sentinel.Core;

public sealed record CanaryObservation(DateTimeOffset At, string State, string Detail);

// Monitoring compares a selected existing file against its initial fingerprint.
// Never resets the baseline automatically, modifies the file or claims ransomware attribution.
public sealed class CanarySession
{
    public const long MaxBytes = 1024 * 1024;
    private readonly string expected;
    public CanarySession(FileFingerprint baseline)
    {
        if (!baseline.Success || !FileIntegrity.ValidHash(baseline.Sha256) ||
            baseline.Bytes is null || baseline.Bytes < 0 || baseline.Bytes > MaxBytes)
            throw new ArgumentException("A valid bounded baseline is required.", nameof(baseline));
        expected = baseline.Sha256!;
    }
    public bool ChangedObserved { get; private set; }
    public CanaryObservation Observe(FileFingerprint current, DateTimeOffset at)
    {
        if (!current.Success || !FileIntegrity.ValidHash(current.Sha256) ||
            current.Bytes is null || current.Bytes < 0 || current.Bytes > MaxBytes)
            return new(at, "Unavailable", "File could not be verified; missing, inaccessible, changed path or size limit. Prior alerts are retained.");
        if (!string.Equals(expected, current.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            ChangedObserved = true;
            return new(at, "Changed", "Fingerprint differs from the original. Review manually; cause and responsible process unknown.");
        }
        return new(at, "Match", ChangedObserved
            ? "Original fingerprint observed again; earlier change remains recorded."
            : "Original fingerprint observed at this check; not a guarantee of continuous integrity.");
    }
}

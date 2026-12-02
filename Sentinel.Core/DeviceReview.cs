using System.Runtime.InteropServices;

namespace Sentinel.Core;

public sealed record SecurityProviderEvidence(string Category, string State, string Detail);

public static class WindowsSecurityStatus
{
    // Documented WSC API. Never change protection configuration.
    [DllImport("wscapi.dll", ExactSpelling = true)]
    private static extern int WscGetSecurityProviderHealth(uint providers, out int health);

    public static SecurityProviderEvidence Interpret(string category, int result, int health) =>
        result != 0 ? new(category, "Unavailable", $"Windows Security Center did not return a successful observation (0x{unchecked((uint)result):X8}).") :
        health switch
        {
            0 => new(category, "Good (reported)", "Windows Security Center reports this provider category as good. Not a Sentinel security verdict."),
            1 => new(category, "Not monitored", "Windows Security Center is not monitoring this category."),
            2 => new(category, "Needs attention", "Windows Security Center reports poor provider health. Review Windows Security."),
            3 => new(category, "Snoozed", "Windows Security Center reports this category is snoozed. Review Windows Security."),
            _ => new(category, "Unknown", "Unrecognized Windows Security Center state.")
        };

    public static IReadOnlyList<SecurityProviderEvidence> Capture()
    {
        var categories = new (string Name, uint Flag)[] { ("Firewall", 1), ("Windows Update", 2), ("Antivirus", 4), ("User Account Control", 32) };
        return categories.Select(category =>
        {
            if (!OperatingSystem.IsWindows()) return new SecurityProviderEvidence(category.Name, "Unavailable", "Windows client API required.");
            try
            {
                int result = WscGetSecurityProviderHealth(category.Flag, out int health);
                return Interpret(category.Name, result, health);
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            { return new SecurityProviderEvidence(category.Name, "Unavailable", "Windows Security Center API unavailable on this device."); }
        }).ToArray();
    }
}

public sealed record ReviewAction(string Area, string Observation, string NextStep);

// Evidence triage: no scores, no malware classifier, no automatic actions.
public static class DeviceReview
{
    public static IReadOnlyList<ReviewAction> Build(Snapshot snapshot, IReadOnlyList<SecurityProviderEvidence> security,
        bool canaryChanged, bool canaryUnavailable, FolderEvidence? folder, int lowStoragePercent = 10)
    {
        if (lowStoragePercent is not (5 or 10 or 15 or 20)) throw new ArgumentOutOfRangeException(nameof(lowStoragePercent));
        var result = new List<ReviewAction>();
        foreach (var row in security.Take(8))
            if (row.State != "Good (reported)")
                result.Add(new(row.Category, row.State, "Open Windows Security to review the reported state; Sentinel does not change settings."));
        if (canaryChanged)
            result.Add(new("Canary", "Selected test file fingerprint changed during this session", "Review the file and known activity. A modification does not establish ransomware or identify its author."));
        if (canaryUnavailable)
            result.Add(new("Canary", "Latest check unavailable", "Check that the selected test file is accessible; no integrity conclusion."));
        if (folder is { CoverageLost: true } || folder is { Discarded: > 0 })
            result.Add(new("Folder", "Observation coverage incomplete or older events discarded", "Review retained events; absence of an event does not prove nothing changed."));
        foreach (var drive in snapshot.Drives.Items.Take(100))
            if (drive.TotalBytes > 0 && drive.FreeBytes >= 0 && drive.FreeBytes <= drive.TotalBytes &&
                drive.FreeBytes / (double)drive.TotalBytes < lowStoragePercent / 100.0)
                result.Add(new("Storage", $"{drive.Name}: less than {lowStoragePercent}% available to this user", "Review large files and backups. Sentinel does not delete files."));
        if (!snapshot.Applications.Complete || !snapshot.Processes.Complete || !snapshot.Connections.Complete || !snapshot.Drives.Complete || snapshot.Udp is { Complete: false })
            result.Add(new("Coverage", "One or more device probes are partial", "Refresh or review unavailable sources; no all-clear verdict."));
        return result;
    }
}

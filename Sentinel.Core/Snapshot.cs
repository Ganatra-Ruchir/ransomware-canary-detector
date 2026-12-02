using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sentinel.Core;

public sealed record ProcessInfo(int Pid, string Name, long? MemoryBytes, DateTimeOffset? StartedAt);
public sealed record ApplicationInfo(string Identity, string Name, string Version, string Publisher);
public sealed record DriveInfoRow(string Name, long TotalBytes, long FreeBytes);
public sealed record ConnectionInfo(string Local, string Remote, string State, uint? OwnerPid = null);
public sealed record Probe<T>(IReadOnlyList<T> Items, string Status, bool Complete);
public sealed record Snapshot(DateTimeOffset CapturedAt, Probe<ProcessInfo> Processes, Probe<ApplicationInfo> Applications,
    Probe<DriveInfoRow> Drives, Probe<ConnectionInfo> Connections, IReadOnlyList<ProcessPassport>? Passports = null, Probe<UdpEndpoint>? Udp = null);
public sealed record Change(string Category, string Action, string Name, string Detail);

public static class SnapshotReader
{
    private const int Limit = 10000;
    private static bool Expected(Exception e) => e is InvalidOperationException or System.ComponentModel.Win32Exception
        or UnauthorizedAccessException or System.Security.SecurityException or IOException or NotSupportedException;
    private static Probe<T> Unknown<T>() => new(Array.Empty<T>(), "Unavailable — access or platform limitation", false);
    public static Snapshot Capture()
    {
        var applications = Applications(); var drives = Drives();
        var before = Processes(); var network = Connections(); var udp = UdpOwnerReader.Capture(); var after = Processes();
        return new(DateTimeOffset.UtcNow, after, applications, drives, network,
            PassportReader.Correlate(before, network, after, udp), udp);
    }

    public static Probe<ProcessInfo> Processes()
    {
        var rows = new List<ProcessInfo>(); var partial = false;
        Process[] all;
        try { all = Process.GetProcesses(); } catch (Exception e) when (Expected(e)) { return Unknown<ProcessInfo>(); }
        try {
            foreach (var p in all.Take(Limit)) {
                try {
                    var name = p.ProcessName; long? memory = null; DateTimeOffset? start = null;
                    try { memory = p.WorkingSet64; } catch (Exception e) when (Expected(e)) { partial = true; }
                    try { start = p.StartTime.ToUniversalTime(); } catch (Exception e) when (Expected(e)) { partial = true; }
                    rows.Add(new(p.Id, name, memory, start));
                } catch (Exception e) when (Expected(e)) { partial = true; }
            }
        } finally { foreach (var p in all) p.Dispose(); }
        partial |= all.Length > Limit;
        return new(rows.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid).ToArray(),
            partial ? "Partial — some processes exited or could not be inspected" : "Observed process snapshot", !partial);
    }

    public static Probe<ApplicationInfo> Applications()
    {
        if (!OperatingSystem.IsWindows()) return Unknown<ApplicationInfo>();
        return WindowsApplications();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static Probe<ApplicationInfo> WindowsApplications()
    {
        const string path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        var rows = new Dictionary<string, ApplicationInfo>(StringComparer.OrdinalIgnoreCase); var partial = false;
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 }) {
            try {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var key = root.OpenSubKey(path, false);
                if (key is null) continue;
                foreach (var name in key.GetSubKeyNames()) {
                    if (rows.Count >= Limit) { partial = true; break; }
                    try {
                        using var app = key.OpenSubKey(name, false);
                        if (app is null) { partial = true; continue; }
                        var display = app.GetValue("DisplayName") as string;
                        if (string.IsNullOrWhiteSpace(display)) continue;
                        var version = app.GetValue("DisplayVersion") as string ?? "Unknown";
                        var publisher = app.GetValue("Publisher") as string ?? "Unknown";
                        var id = $"{hive}/{view}/{name}";
                        rows[id] = new(id, display, version, publisher);
                    } catch (Exception e) when (Expected(e)) { partial = true; }
                }
            } catch (Exception e) when (Expected(e)) { partial = true; }
        }
        return new(rows.Values.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToArray(),
            partial ? "Partial — some uninstall entries unavailable" : "Registry uninstall entries; not a complete package inventory", !partial);
    }

    public static Probe<DriveInfoRow> Drives()
    {
        var rows = new List<DriveInfoRow>(); var partial = false;
        DriveInfo[] drives;
        try { drives = DriveInfo.GetDrives(); } catch (Exception e) when (Expected(e)) { return Unknown<DriveInfoRow>(); }
        foreach (var d in drives.Take(Limit)) {
            try {
                // Do not query capacity on network, optical or unready drives.
                if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                rows.Add(new(d.Name, d.TotalSize, d.AvailableFreeSpace));
            } catch (Exception e) when (Expected(e)) { partial = true; }
        }
        partial |= drives.Length > Limit;
        return new(rows, partial ? "Partial — some fixed drives unavailable" : "Ready fixed drives only", !partial);
    }

    public static Probe<ConnectionInfo> Connections()
    {
        if (OperatingSystem.IsWindows()) {
            try { return TcpOwnerReader.Capture(); }
            catch (Exception e) when (Expected(e) || e is DllNotFoundException or EntryPointNotFoundException) { return Unknown<ConnectionInfo>(); }
        }
        try {
            var all = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            var rows = all.Take(Limit).Select(c => new ConnectionInfo(c.LocalEndPoint.ToString(),
                c.RemoteEndPoint.ToString(), c.State.ToString())).ToArray();
            return new(rows, all.Length > Limit ? "Partial — display limit reached" : "TCP endpoints only; no app attribution or traffic contents", all.Length <= Limit);
        } catch (Exception e) when (Expected(e) || e is NetworkInformationException) { return Unknown<ConnectionInfo>(); }
    }
}

public static class SnapshotDiff
{
    public static IReadOnlyList<Change> Compare(Snapshot before, Snapshot after)
    {
        var changes = new List<Change>();
        // Never infer removals from incomplete acquisition.
        if (!before.Applications.Complete || !after.Applications.Complete) {
            changes.Add(new("Applications", "Unknown", "Comparison unavailable", "One or both registry snapshots were incomplete."));
        } else {
            var a = before.Applications.Items.ToDictionary(x => x.Identity, StringComparer.OrdinalIgnoreCase);
            var b = after.Applications.Items.ToDictionary(x => x.Identity, StringComparer.OrdinalIgnoreCase);
            foreach (var (id, app) in b) {
                if (!a.TryGetValue(id, out var old)) changes.Add(new("Applications", "New entry", app.Name, app.Version));
                else if (old != app) changes.Add(new("Applications", "Changed entry", app.Name, $"{old.Version} → {app.Version}; {old.Publisher} → {app.Publisher}"));
            }
            foreach (var (id, app) in a)
                if (!b.ContainsKey(id)) changes.Add(new("Applications", "Missing entry", app.Name, "Registry entry no longer observed; uninstall not proven."));
        }
        if (!before.Drives.Complete || !after.Drives.Complete) {
            changes.Add(new("Storage", "Unknown", "Comparison unavailable", "One or both fixed-drive snapshots were incomplete."));
        } else {
            var a = before.Drives.Items.ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);
            foreach (var d in after.Drives.Items) {
                if (a.TryGetValue(d.Name, out var old) && old.TotalBytes == d.TotalBytes && old.FreeBytes != d.FreeBytes)
                    changes.Add(new("Storage", "Free space changed", d.Name, $"{d.FreeBytes - old.FreeBytes:+#,0;-#,0;0} bytes"));
            }
        }
        changes.AddRange(ProcessChanges(before.Processes, after.Processes));
        return changes;
    }

    // PID alone is not identity: Windows can reuse it between snapshots.
    public static IReadOnlyList<Change> ProcessChanges(Probe<ProcessInfo> before, Probe<ProcessInfo> after)
    {
        var result = new List<Change>();
        var a = before.Items.Where(p => p.StartedAt.HasValue).ToLookup(p => (p.Pid, p.StartedAt));
        var b = after.Items.Where(p => p.StartedAt.HasValue).ToLookup(p => (p.Pid, p.StartedAt));
        var uncertain = !before.Complete || !after.Complete ||
            before.Items.Any(p => !p.StartedAt.HasValue) || after.Items.Any(p => !p.StartedAt.HasValue);
        if (uncertain) {
            result.Add(new("Processes", "Unknown", "Lifecycle comparison limited",
                "Incomplete process identity or acquisition; no start or exit inferred."));
            return result;
        }
        foreach (var group in b)
            if (!a.Contains(group.Key))
                foreach (var p in group.Take(1))
                    result.Add(new("Processes", "Newly observed", p.Name, $"PID {p.Pid}; start {p.StartedAt:O}. Not a security verdict."));
        foreach (var group in a)
            if (!b.Contains(group.Key))
                foreach (var p in group.Take(1))
                    result.Add(new("Processes", "No longer observed", p.Name, $"PID {p.Pid}; start {p.StartedAt:O}. Exit not proven."));
        return result;
    }
}

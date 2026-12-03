using System.Windows;
using Sentinel.Core;
namespace Sentinel.Desktop;

public partial class MainWindow : Window
{
    private Snapshot? current, baseline;
    private bool capturing;
    private bool windowClosed;
    private bool canaryUnavailable;
    private IReadOnlyList<SecurityProviderEvidence> securityEvidence = Array.Empty<SecurityProviderEvidence>();
    private CancellationTokenSource? storageCancellation;
    private readonly SessionTimeline timeline = new();
    private readonly BehaviorHistory behavior = new();
    private readonly DeviceTwin twin = new();
    private readonly ReviewPolicySession reviewPolicy = new();
    private void ClearTimeline(object sender, RoutedEventArgs e) { timeline.Clear(); RenderTimeline(); }
    private void RenderTimeline() { TimelineGrid.ItemsSource = timeline.Entries; TimelineStatus.Text = $"{timeline.Entries.Count} records · {timeline.Discarded} older records discarded · memory only"; var incidents=IncidentContext.Build(timeline.Entries,timeline.Discarded); IncidentGrid.ItemsSource=incidents; IncidentGrid.SelectedItem=incidents.FirstOrDefault(); RefreshHomeIncident(incidents); IncidentStatus.Text=$"{incidents.Count} retained incident observations (maximum 50) · not a threat verdict"; }
    public MainWindow()
    {
        InitializeComponent();
        ConfigureHome();
        NetworkOrbit.Motion=VisualMotion.IsChecked==true;
        HomeIncidentFlow.Motion=VisualMotion.IsChecked==true;
        IncidentFlow.Motion=IncidentMotion.IsChecked==true;
        Closed += (_, _) => { windowClosed = true; malwareCancellation?.Cancel(); storageCancellation?.Cancel(); batchCancellation?.Cancel(); duplicateCancellation?.Cancel(); messageGeneration++; processReviewGeneration++; };
        feedTimer.Tick += PollLocalFeed;
        Closed += (_, _) => StopFeedCore();
        malwareWatchTimer.Tick += PollMalwareWatch;
        Closed += (_, _) => StopMalwareWatchCore();
        canaryTimer.Tick += CheckCanary;
        snapshotTimer.Tick += async (_, _) => await Capture(true);
        Closed += (_, _) => { snapshotTimer.Stop(); snapshotGeneration++; };
        updateTimer.Tick += async (_, _) => await CheckUpdates();
        Closed += (_, _) => { updateTimer.Stop(); updateConsent?.Cancel(); updateConsent?.Dispose(); updateConsent = null; };
        folderTimer.Tick += (_, _) => RenderFolderWatch();
        Closed += (_, _) => { folderTimer.Stop(); folderSession?.Dispose(); folderSession = null; };
        Closed += (_, _) => { canaryTimer.Stop(); canaryGeneration++; canary = null; canaryPath = null; };
    }
    private async void OnLoaded(object sender, RoutedEventArgs e) => await Capture();
    private async void Refresh(object sender, RoutedEventArgs e) => await Capture();
    private void SaveBaseline(object sender, RoutedEventArgs e)
    {
        if (current is null || capturing) return;
        baseline = current;
        ChangesGrid.ItemsSource = Array.Empty<Change>();
        BaselineStatus.Text = $"Baseline saved in this session: {baseline.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC. Refresh to compare.";
    }
    private async Task Capture(bool periodic = false)
    {
        if (capturing || windowClosed || (periodic && !snapshotTimer.IsEnabled)) return;
        var generation = snapshotGeneration;
        capturing = true; RefreshButton.IsEnabled = false; BaselineButton.IsEnabled = false;
        CaptureStatus.Text = "Reading supported system information…";
        try {
            var capture = await Task.Run(() => (Snapshot: SnapshotReader.Capture(), Security: WindowsSecurityStatus.Capture()));
            if (windowClosed || (periodic && generation != snapshotGeneration)) return;
            var result = capture.Snapshot;
            securityEvidence = capture.Security;
            SecurityGrid.ItemsSource = securityEvidence;
            timeline.Add(current, result);
            RenderTimeline();
            PassportGrid.ItemsSource = behavior.Observe(result.Passports ?? Array.Empty<ProcessPassport>());
            current = result;
            twin.Observe(result,securityEvidence); RenderTwinChoices();
            RenderReview();
            try { deviceHistory.Add(result); RenderHistory(); }
            catch (ArgumentException) { HistoryAction.Text = "Snapshot timestamp or counts outside supported history range."; }
            AppsGrid.ItemsSource = result.Applications.Items; ProcessGrid.ItemsSource = result.Processes.Items;
            NetworkGrid.ItemsSource = result.Connections.Items; DriveGrid.ItemsSource = result.Drives.Items;
            UdpGrid.ItemsSource = result.Udp?.Items;
            UdpStatus.Text = result.Udp is null ? "UDP unavailable" : $"{Count(result.Udp)} endpoints · {result.Udp.Status}";
            AppsCount.Text = Count(result.Applications); ProcessCount.Text = Count(result.Processes);
            ConnectionCount.Text = Count(result.Connections); DriveCount.Text = Count(result.Drives);
            AppsStatus.Text = result.Applications.Status; ProcessStatus.Text = result.Processes.Status;
            ConnectionStatus.Text = result.Connections.Status; DriveStatus.Text = result.Drives.Status;
            if (baseline is not null) {
                var changes = SnapshotDiff.Compare(baseline, result);
                ChangesGrid.ItemsSource = changes;
                BaselineStatus.Text = $"{changes.Count} comparison records since {baseline.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC. Review the Changes tab.";
            }
            RenderCommandCenter(result);
            CaptureStatus.Text = $"Last snapshot: {result.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC · not continuous protection";
        } catch (Exception) {
            if (!windowClosed && (!periodic || generation == snapshotGeneration)) CaptureStatus.Text = "Snapshot failed. Previous values, if any, are stale; refresh to retry.";
        } finally {
            capturing = false; if (!windowClosed) { RefreshButton.IsEnabled = true; BaselineButton.IsEnabled = current is not null; }
        }
    }
    private string? reviewedHash;
    private async void ReviewFile(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Choose one local file to fingerprint", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        reviewedHash = null;
        ReviewFileButton.IsEnabled = false; CompareFileButton.IsEnabled = false;
        ReviewFileName.Text = System.IO.Path.GetFileName(dialog.FileName);
        ObservedHash.Text = "";
        FileReviewStatus.Text = "Reading selected file locally…";
        HashComparison.Text = "";
        try
        {
            var path = dialog.FileName;
            var result = await Task.Run(() => FileIntegrity.ReviewSelectedFile(path));
            reviewedHash = result.Sha256;
            ObservedHash.Text = result.Sha256 ?? "";
            FileReviewStatus.Text = result.Bytes.HasValue ? $"{result.Status} · {result.Bytes.Value:N0} bytes" : result.Status;
        }
        catch (Exception)
        {
            FileReviewStatus.Text = "Review failed; no fingerprint available.";
        }
        finally
        {
            ReviewFileButton.IsEnabled = true;
            CompareFileButton.IsEnabled = reviewedHash is not null;
        }
    }
    private void CompareFile(object sender, RoutedEventArgs e)
    {
        HashComparison.Text = FileIntegrity.Compare(reviewedHash, ExpectedHash.Text.Trim());
    }
    private readonly System.Windows.Threading.DispatcherTimer canaryTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private CanarySession? canary;
    private string? canaryPath;
    private bool canaryBusy;
    private int canaryGeneration;
    private async void StartCanary(object sender, RoutedEventArgs e)
    {
        if (canaryBusy || canary is not null) return;
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Choose an existing non-sensitive test file (up to 1 MiB)", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        if (MessageBox.Show(this, "Sentinel will read this selected file every five seconds while this window remains open. Choose a disposable test file. No file is changed or blocked. Start monitoring?", "Confirm canary scope", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        canaryBusy = true; CanaryStart.IsEnabled = false;
        CanaryStatus.Text = "Capturing baseline…";
        try
        {
            var path = dialog.FileName;
            var result = await Task.Run(() => FileIntegrity.ReviewSelectedFile(path, CanarySession.MaxBytes));
            if (windowClosed) return;
            if (!result.Success) { CanaryStatus.Text = result.Status; return; }
            canary = new CanarySession(result); canaryPath = path;
            CanaryFile.Text = System.IO.Path.GetFileName(path);
            CanaryStatus.Text = "Monitoring · baseline captured";
            canaryUnavailable = false;
            CanaryAlert.Text = "No difference observed yet";
            RenderReview();
            CanaryStop.IsEnabled = true;
            canaryTimer.Start(); RecordMonitor("Canary","Started");
        }
        catch (Exception) { CanaryStatus.Text = "Cannot establish baseline."; }
        finally { canaryBusy = false; CanaryStart.IsEnabled = canary is null; }
    }
    private async void CheckCanary(object? sender, EventArgs e)
    {
        if (canaryBusy || canary is null || canaryPath is null) return;
        canaryBusy = true;
        var generation = canaryGeneration; var session = canary; var path = canaryPath;
        try
        {
            var result = await Task.Run(() => FileIntegrity.ReviewSelectedFile(path, CanarySession.MaxBytes));
            if (generation != canaryGeneration) return;
            var observed = session.Observe(result, DateTimeOffset.UtcNow);
            canaryUnavailable = observed.State == "Unavailable";
            RecordMonitor("Canary", observed.State);
            CanaryStatus.Text = $"{observed.At:HH:mm:ss} UTC · {observed.State} · {observed.Detail}";
            if (session.ChangedObserved) CanaryAlert.Text = "Change observed — review this test file. Not a ransomware verdict.";
            else if (observed.State == "Unavailable") CanaryAlert.Text = "Coverage unavailable — no integrity conclusion.";
            else CanaryAlert.Text = "No difference observed yet";
            RenderReview();
        }
        catch (Exception) { if (generation == canaryGeneration) { canaryUnavailable = true; RecordMonitor("Canary","Unavailable"); CanaryStatus.Text = "Check failed; integrity unknown."; RenderReview(); } }
        finally { canaryBusy = false; CanaryStart.IsEnabled = canary is null; }
    }
    private void StopCanary(object sender, RoutedEventArgs e)
    {
        canaryTimer.Stop(); canaryGeneration++; canary = null; canaryPath = null;
        CanaryFile.Text = "No active file"; CanaryStatus.Text = "Monitoring stopped";
        CanaryStop.IsEnabled = false; CanaryStart.IsEnabled = !canaryBusy;
        canaryUnavailable = false; RecordMonitor("Canary","Stopped"); RenderReview();
    }
    private async void ReviewSignature(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Choose a local executable or DLL", Filter = "Executable files (*.exe;*.dll)|*.exe;*.dll", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        SignatureButton.IsEnabled = false;
        SignatureFile.Text = System.IO.Path.GetFileName(dialog.FileName);
        SignatureStatus.Text = "Checking Windows local trust policy…";
        SignatureDetail.Text = "";
        try
        {
            var path = dialog.FileName;
            var result = await Task.Run(() => SignatureReview.VerifySelectedFile(path));
            SignatureStatus.Text = result.Status;
            SignatureDetail.Text = result.Detail;
        }
        catch (Exception) { SignatureStatus.Text = "Review failed; trust unknown."; }
        finally { SignatureButton.IsEnabled = true; }
    }
    private void ReviewLocalModel(object sender,RoutedEventArgs e)
    {
        var result=LocalSpamModel.Review(MessageText.Text);
        LocalModelStatus.Text=$"{result.Status}. {LocalSpamModel.Benchmark}";
    }
    private void ReviewMessage(object sender, RoutedEventArgs e)
    {
        var result = MessageReview.Analyze(MessageText.Text);
        MessageFindings.ItemsSource = result.Findings;
        MessageStatus.Text = $"{result.Status} · {result.LinksExamined} links examined · {result.Findings.Count} observations";
    }
    private void ClearMessage(object sender, RoutedEventArgs e)
    {
        MessageText.Clear();
        MessageFindings.ItemsSource = Array.Empty<MessageFinding>();
        MessageStatus.Text = "No message reviewed";
        LocalModelStatus.Text = "Model not run. Historical English SMS research only.";
    }
    private async void CreateVerifiedCopy(object sender, RoutedEventArgs e)
    {
        var expected = CopyExpectedHash.Text.Trim();
        if (expected.Length != 0 && !FileIntegrity.ValidHash(expected))
        {
            CopyStatus.Text = "Expected SHA-256 must contain 64 hexadecimal characters.";
            return;
        }
        var source = new Microsoft.Win32.OpenFileDialog { Title = "Choose source file or backup to restore", CheckFileExists = true, Multiselect = false };
        if (source.ShowDialog(this) != true) return;
        var destination = new Microsoft.Win32.SaveFileDialog { Title = "Choose a new destination file (never overwrites)", FileName = System.IO.Path.GetFileName(source.FileName), OverwritePrompt = false, AddExtension = false };
        if (destination.ShowDialog(this) != true) return;
        if (MessageBox.Show(this, $"Create a new verified copy?\n\nSource: {source.FileName}\nDestination: {destination.FileName}\n\nExisting files will not be overwritten. An interrupted copy may leave a new incomplete file.", "Confirm copy", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        CopyButton.IsEnabled = false; CopyHash.Text = ""; CopyStatus.Text = "Reading and verifying selected files…";
        try
        {
            var result = await Task.Run(() => VerifiedCopy.Create(source.FileName, destination.FileName, expected));
            CopyStatus.Text = result.Status;
            CopyHash.Text = result.Verified ? $"{result.Sha256} · {result.Bytes:N0} bytes" : "";
        }
        catch (Exception) { CopyStatus.Text = "Copy failed. Check the destination manually; no automatic cleanup."; }
        finally { CopyButton.IsEnabled = true; }
    }
    private FolderWatchSession? folderSession;
    private readonly System.Windows.Threading.DispatcherTimer folderTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private void StartFolderWatch(object sender, RoutedEventArgs e)
    {
        if (folderSession is not null) return;
        var policy = new FolderPolicy(FolderNames.IsChecked == true, FolderWrites.IsChecked == true);
        if (!policy.Names && !policy.Modifications) { FolderStatus.Text = "Choose at least one observation type."; return; }
        var dialog = new Microsoft.Win32.OpenFolderDialog { Title = "Choose one folder to observe", Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        if (MessageBox.Show(this, "Observe immediate child names and selected filesystem events while this window is open? No contents are read, no files are blocked or changed. Stop at any time.", "Confirm folder scope", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            folderSession = new FolderWatchSession(dialog.FolderName, policy);
            FolderScope.Text = dialog.FolderName;
            FolderStart.IsEnabled = false; FolderStop.IsEnabled = true;
            FolderNames.IsEnabled = false; FolderWrites.IsEnabled = false;
            folderTimer.Start(); RecordMonitor("Folder","Started"); RenderFolderWatch();
        }
        catch (Exception) { FolderStatus.Text = "Cannot observe this folder. Check local path and access."; }
    }
    private void RenderFolderWatch()
    {
        if (folderSession is null) return;
        var state = folderSession.Snapshot();
        FolderGrid.ItemsSource = state.Events;
        if (state.CoverageLost || state.Discarded > 0) RecordMonitor("Folder","Coverage incomplete");
        RenderReview();
        FolderStatus.Text = $"Observing · {state.Events.Count} retained events · {state.Discarded} discarded" +
            (state.CoverageLost ? " · Coverage lost; events may be missing" : " · Best-effort observation");
    }
    private void StopFolderWatch(object sender, RoutedEventArgs e)
    {
        folderTimer.Stop(); folderSession?.Dispose(); folderSession = null;
        FolderGrid.ItemsSource = Array.Empty<FolderEvent>(); FolderScope.Text = "No active folder";
        FolderStatus.Text = "Stopped; session events cleared";
        FolderStart.IsEnabled = true; FolderStop.IsEnabled = false;
        FolderNames.IsEnabled = true; FolderWrites.IsEnabled = true;
        RecordMonitor("Folder","Stopped"); RenderReview();
    }
    private readonly System.Windows.Threading.DispatcherTimer updateTimer = new() { Interval = TimeSpan.FromHours(6) };
    private CancellationTokenSource? updateConsent;
    private CancellationTokenSource? checkingConsent;
    private async void ToggleUpdateChecks(object sender, RoutedEventArgs e)
    {
        if (UpdateOptIn.IsChecked == true)
        {
            updateConsent = new CancellationTokenSource();
            updateTimer.Start();
            await CheckUpdates();
        }
        else
        {
            updateTimer.Stop();
            updateConsent?.Cancel(); updateConsent?.Dispose(); updateConsent = null;
            UpdateStatus.Text = "Automatic checks off. No update requests are made.";
        }
    }
    private async Task CheckUpdates()
    {
        var consent = updateConsent;
        if (windowClosed || consent is null || ReferenceEquals(checkingConsent, consent)) return;
        var token = consent.Token;
        checkingConsent = consent;
        UpdateStatus.Text = "Checking official GitHub release metadata…";
        try
        {
            var version = typeof(MainWindow).Assembly.GetName().Version ?? new Version(0,1,0);
            var result = await UpdateDiscovery.CheckAsync(version, token);
            if (!windowClosed && !token.IsCancellationRequested && ReferenceEquals(updateConsent, consent))
                UpdateStatus.Text = result.AvailableVersion is null ? result.Status : $"{result.AvailableVersion}: {result.Status}";
        }
        finally
        {
            if (ReferenceEquals(checkingConsent, consent)) checkingConsent = null;
        }
    }
    private void OpenReleasePage(object sender, RoutedEventArgs e)
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(UpdateDiscovery.ReleasePage) { UseShellExecute = true }); }
        catch (Exception) { UpdateStatus.Text = "Cannot open browser. Visit the repository release page manually."; }
    }
    private readonly DeviceHistory deviceHistory = new();
    private bool historyImported;
    private bool historyBusy;
    private void RenderHistory()
    {
        HistoryGrid.ItemsSource = deviceHistory.Points.Reverse().ToArray();
        HistoryStatus.Text = $"{deviceHistory.Points.Count} aggregate snapshots · last {DeviceHistory.Limit} retained" +
            (historyImported ? " · includes imported, unauthenticated observations" : " · current session");
    }
    private async void SaveHistory(object sender, RoutedEventArgs e)
    {
        if (historyBusy) return;
        var rows = deviceHistory.Points;
        var dialog = new Microsoft.Win32.SaveFileDialog { Title = "Save aggregate device history to a new local JSON file", Filter = "JSON history (*.json)|*.json", FileName = "sentinel-history.json", AddExtension = true, DefaultExt = ".json", OverwritePrompt = false };
        if (dialog.ShowDialog(this) != true) return;
        SetHistoryBusy(true);
        try { HistoryAction.Text = (await Task.Run(() => DeviceHistory.SaveNew(dialog.FileName, rows))).Status; }
        catch (Exception) { HistoryAction.Text = "History save failed. Check the selected destination."; }
        finally { SetHistoryBusy(false); }
    }
    private async void LoadHistory(object sender, RoutedEventArgs e)
    {
        if (historyBusy) return;
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Open a local Sentinel aggregate history file", Filter = "JSON history (*.json)|*.json", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        SetHistoryBusy(true);
        try
        {
            var result = await Task.Run(() => DeviceHistory.Load(dialog.FileName));
            if (!result.Success) { HistoryAction.Text = result.Status; return; }
            if (MessageBox.Show(this, "Replace the in-memory aggregate history with this imported file? Its origin is not authenticated. Existing disk files are not modified.", "Confirm history import", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            deviceHistory.Replace(result.Points!);
            historyImported = true;
            if (current is not null) deviceHistory.Add(current);
            RenderHistory();
            HistoryAction.Text = result.Status;
        }
        catch (Exception) { HistoryAction.Text = "History import failed."; }
        finally { SetHistoryBusy(false); }
    }
    private void ClearHistory(object sender, RoutedEventArgs e)
    {
        if (historyBusy) return;
        deviceHistory.Clear(); historyImported = false; RenderHistory();
        HistoryAction.Text = "In-memory aggregate history cleared. Previously exported files are unchanged.";
    }
    private void SetHistoryBusy(bool busy)
    {
        historyBusy = busy;
        HistorySave.IsEnabled = !busy; HistoryLoad.IsEnabled = !busy; HistoryClear.IsEnabled = !busy;
    }
    private void ClearBehavior(object sender, RoutedEventArgs e)
    {
        behavior.Clear();
        PassportGrid.ItemsSource = current?.Passports?.Select(p => p with { Behavior = null }).ToArray();
        BehaviorDetails.Text = "Session behavior history cleared. Refresh to start a new observation.";
    }
    private static string ObservedPeak(long? value) => value?.ToString("N0") ?? "Unknown";
    private int processReviewGeneration;
    private bool processReviewBusy;
    private void ProcessSelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        processReviewGeneration++;
        if (ProcessReviewButton is null) return;
        ProcessReviewButton.IsEnabled = !processReviewBusy && PassportGrid.SelectedItem is ProcessPassport { StartedAt: not null, Pid: > 0 };
        if (BehaviorDetails is not null)
        {
            BehaviorDetails.Text = PassportGrid.SelectedItem is ProcessPassport selected
                ? selected.Behavior is BehaviorSummary h
                    ? $"{h.Samples:N0} consecutive samples · Peak observed memory {ObservedPeak(h.PeakMemoryBytes)} bytes · TCP {ObservedPeak(h.PeakTcp)} · UDP binds {ObservedPeak(h.PeakUdp)}. {selected.UdpEvidence}. Peaks may be lower bounds; session only."
                    : $"No stable consecutive history. {selected.UdpEvidence}."
                : "Select a process to review its consecutive observations.";
        }
        ProcessReviewStatus.Text = "Select a process, then explicitly inspect its executable.";
        ProcessReviewPath.Text = ""; ProcessReviewHash.Text = ""; ProcessReviewTrust.Text = "";
    }
    private async void InspectProcessExecutable(object sender, RoutedEventArgs e)
    {
        if (processReviewBusy || PassportGrid.SelectedItem is not ProcessPassport p || p.StartedAt is null) return;
        if (MessageBox.Show(this, $"Inspect the executable path and local disk file for {p.Name} (PID {p.Pid})? Reads are limited to 64 MiB; no process memory or network data is accessed.", "Confirm executable review", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var generation = processReviewGeneration;
        processReviewBusy = true; ProcessReviewButton.IsEnabled = false;
        ProcessReviewStatus.Text = "Checking selected process identity and local disk file…";
        ProcessReviewPath.Text = ""; ProcessReviewHash.Text = ""; ProcessReviewTrust.Text = "";
        try
        {
            var result = await Task.Run(() => ProcessImageReview.Inspect(p.Pid, p.StartedAt));
            if (generation != processReviewGeneration) return;
            ProcessReviewStatus.Text = $"PID {p.Pid} · {result.Identity.Status}";
            ProcessReviewPath.Text = result.Identity.ImagePath ?? "";
            ProcessReviewHash.Text = result.Fingerprint is null ? "Disk fingerprint unavailable" :
                result.Fingerprint.Success ? $"SHA-256: {result.Fingerprint.Sha256}" : result.Fingerprint.Status;
            ProcessReviewTrust.Text = result.Signature is null ? "Disk signature not verified" :
                $"{result.Signature.Status} · {result.Signature.Detail}";
        }
        catch (Exception) { if (generation == processReviewGeneration) ProcessReviewStatus.Text = "Executable review failed; identity unknown."; }
        finally
        {
            processReviewBusy = false;
            ProcessReviewButton.IsEnabled = PassportGrid.SelectedItem is ProcessPassport { StartedAt: not null, Pid: > 0 };
        }
    }
    private void RefreshReview(object sender, RoutedEventArgs e) => RenderReview();
    private void RenderReview()
    {
        if (windowClosed || current is null) return;
        var rows = DeviceReview.Build(current, securityEvidence, canary?.ChangedObserved == true,
            canaryUnavailable, folderSession?.Snapshot(), reviewPolicy.Current.LowStoragePercent);
        ReviewGrid.ItemsSource = rows;
        ReviewSummary.Text = $"{rows.Count} review items · system sources observed at {current.CapturedAt:HH:mm:ss} UTC · not a safety verdict";
    }
    private async void InspectStorageFolder(object sender, RoutedEventArgs e)
    {
        if (storageCancellation is not null) return;
        var dialog = new Microsoft.Win32.OpenFolderDialog { Title = "Choose one local folder for storage metadata review", Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        if (MessageBox.Show(this, "Read immediate child file names, sizes and modified dates? No contents are read, subfolders are not scanned, and nothing is deleted.", "Confirm storage scope", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        using var cancel = new CancellationTokenSource();
        storageCancellation = cancel;
        StorageInspect.IsEnabled = false; StorageCancel.IsEnabled = true;
        StorageAuditGrid.ItemsSource = Array.Empty<StorageEntry>();
        StorageAuditStatus.Text = "Reading selected folder metadata…";
        try
        {
            var result = await Task.Run(() => StorageAudit.Inspect(dialog.FolderName, cancel.Token));
            if (windowClosed) return;
            StorageAuditGrid.ItemsSource = result.Entries;
            StorageAuditStatus.Text = $"{result.Status} · {result.FilesObserved:N0} files · {result.ObservedBytes:N0} bytes observed · {result.Skipped:N0} skipped · showing {result.Entries.Count}";
        }
        catch (Exception) { if (!windowClosed) StorageAuditStatus.Text = "Storage review failed; no conclusion."; }
        finally
        {
            storageCancellation = null;
            if (!windowClosed) { StorageInspect.IsEnabled = true; StorageCancel.IsEnabled = false; }
        }
    }
    private void CancelStorageFolder(object sender, RoutedEventArgs e) => storageCancellation?.Cancel();
    private void ClearStorageReview(object sender, RoutedEventArgs e)
    {
        if (storageCancellation is not null) return;
        StorageAuditGrid.ItemsSource = Array.Empty<StorageEntry>();
        StorageAuditStatus.Text = "No folder reviewed";
    }
    private BackupManifestDocument? lastManifest;
    private bool manifestBusy;
    private CancellationTokenSource? batchCancellation;
    private async void CreateBatchCopy(object sender, RoutedEventArgs e)
    {
        if (batchCancellation is not null) return;
        var source = new Microsoft.Win32.OpenFileDialog { Title = "Select up to 16 files for backup or restore", CheckFileExists = true, Multiselect = true };
        if (source.ShowDialog(this) != true) return;
        if (source.FileNames.Length > BatchRecovery.MaxFiles) { BatchStatus.Text = "Select at most 16 files."; return; }
        var destination = new Microsoft.Win32.OpenFolderDialog { Title = "Choose an existing local destination folder", Multiselect = false };
        if (destination.ShowDialog(this) != true) return;
        if (MessageBox.Show(this, $"Copy {source.FileNames.Length} selected files into {destination.FolderName}? Existing files will not be overwritten. Each file is limited to 64 MiB. Failed or cancelled runs retain previously created files.", "Confirm batch copy", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        using var cancel = new CancellationTokenSource();
        batchCancellation = cancel;
        lastManifest = null; ManifestSave.IsEnabled = false;
        BatchCopyButton.IsEnabled = false; BatchCancel.IsEnabled = true;
        BatchGrid.ItemsSource = Array.Empty<BatchCopyRow>();
        BatchStatus.Text = "Copying and verifying selected files…";
        try
        {
            var result = await Task.Run(() => BatchRecovery.Create(source.FileNames,destination.FolderName,cancel.Token));
            if (windowClosed) return;
            BatchGrid.ItemsSource = result.Files;
            lastManifest = BackupManifest.FromCompleteBatch(result,source.FileNames.Length).Manifest;
            ManifestSave.IsEnabled = lastManifest is not null && !manifestBusy;
            BatchStatus.Text = $"{result.Status} · {result.Files.Count(x=>x.Verified)} of {source.FileNames.Length} verified";
        }
        catch (Exception) { if (!windowClosed) BatchStatus.Text = "Batch failed; review destination manually."; }
        finally
        {
            batchCancellation = null;
            if (!windowClosed) { BatchCopyButton.IsEnabled = true; BatchCancel.IsEnabled = false; }
        }
    }
    private void CancelBatchCopy(object sender, RoutedEventArgs e) => batchCancellation?.Cancel();
    private async void SaveBackupManifest(object sender,RoutedEventArgs e)
    {
        if (manifestBusy || lastManifest is not BackupManifestDocument doc) return;
        var dialog = new Microsoft.Win32.SaveFileDialog { Title = "Save a new backup reference", Filter = "JSON reference (*.json)|*.json", AddExtension = true, DefaultExt = ".json", FileName = "sentinel-backup-reference-" + doc.CreatedAt.ToString("yyyyMMdd-HHmmss") };
        if (dialog.ShowDialog(this) != true) return;
        if (MessageBox.Show(this,"Save file names and SHA-256 fingerprints locally in a new JSON file? No file contents are included. Keep this reference in a trusted separate location.","Confirm reference export",MessageBoxButton.YesNo,MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        SetManifestBusy(true);
        try {
            var result = await Task.Run(() => BackupManifest.SaveNew(dialog.FileName,doc));
            if (!windowClosed) ManifestStatus.Text = result.Status;
        } catch (Exception) { if (!windowClosed) ManifestStatus.Text = "Reference export failed."; }
        finally { if (!windowClosed) SetManifestBusy(false); }
    }
    private async void VerifyBackupManifest(object sender,RoutedEventArgs e)
    {
        if (manifestBusy) return;
        var reference = new Microsoft.Win32.OpenFileDialog { Title = "Choose trusted backup reference", Filter = "JSON reference (*.json)|*.json", CheckFileExists = true };
        if (reference.ShowDialog(this) != true) return;
        var files = new Microsoft.Win32.OpenFileDialog { Title = "Choose up to 16 files to verify", CheckFileExists = true, Multiselect = true };
        if (files.ShowDialog(this) != true) return;
        if (files.FileNames.Length > BatchRecovery.MaxFiles) { ManifestStatus.Text = "Select at most 16 files."; return; }
        if (MessageBox.Show(this,"Read the selected reference and selected matching files locally, up to 64 MiB each? No paths from the reference are followed, and nothing is restored or modified.","Confirm backup verification",MessageBoxButton.YesNo,MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        SetManifestBusy(true); ManifestGrid.ItemsSource = Array.Empty<ManifestCheck>();
        ManifestStatus.Text = "Checking selected reference and files…";
        try {
            var result = await Task.Run(() => {
                var loaded = BackupManifest.Load(reference.FileName);
                return loaded.Manifest is BackupManifestDocument doc ? BackupManifest.Verify(doc,files.FileNames) :
                    new ManifestVerification(loaded.Status,Array.Empty<ManifestCheck>());
            });
            if (!windowClosed) { ManifestGrid.ItemsSource = result.Files; ManifestStatus.Text = result.Status; }
        } catch (Exception) { if (!windowClosed) ManifestStatus.Text = "Reference check failed; integrity unknown."; }
        finally { if (!windowClosed) SetManifestBusy(false); }
    }
    private void SetManifestBusy(bool busy)
    {
        manifestBusy = busy; ManifestVerify.IsEnabled = !busy; ManifestSave.IsEnabled = !busy && lastManifest is not null;
    }
    private CancellationTokenSource? duplicateCancellation;
    private async void InspectDuplicates(object sender, RoutedEventArgs e)
    {
        if (duplicateCancellation is not null) return;
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Choose 2 to 16 files to compare", CheckFileExists = true, Multiselect = true };
        if (dialog.ShowDialog(this) != true) return;
        if (dialog.FileNames.Length is < 2 or > DuplicateReview.MaxFiles) { DuplicateStatus.Text = "Choose 2 to 16 files."; return; }
        if (MessageBox.Show(this,"Read the selected files, up to 16 MiB each, to compare SHA-256 fingerprints? No files will be changed or deleted.","Confirm file comparison",MessageBoxButton.YesNo,MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        using var cancel = new CancellationTokenSource();
        duplicateCancellation = cancel;
        DuplicateStart.IsEnabled = false; DuplicateCancel.IsEnabled = true;
        DuplicateGrid.ItemsSource = Array.Empty<DuplicateRow>();
        DuplicateStatus.Text = "Comparing selected files…";
        try
        {
            var result = await Task.Run(() => DuplicateReview.Inspect(dialog.FileNames,cancel.Token));
            if (windowClosed) return;
            DuplicateGrid.ItemsSource = result.Rows; DuplicateStatus.Text = result.Status;
        }
        catch (Exception) { if (!windowClosed) DuplicateStatus.Text = "Comparison failed; no conclusion."; }
        finally { duplicateCancellation = null; if (!windowClosed) { DuplicateStart.IsEnabled = true; DuplicateCancel.IsEnabled = false; } }
    }
    private void CancelDuplicates(object sender,RoutedEventArgs e) => duplicateCancellation?.Cancel();
    private void ClearDuplicates(object sender,RoutedEventArgs e)
    {
        if (duplicateCancellation is not null) return;
        DuplicateGrid.ItemsSource = Array.Empty<DuplicateRow>(); DuplicateStatus.Text = "No files compared";
    }
    private bool importingMessage;
    private int messageGeneration;
    private async void ImportMessage(object sender,RoutedEventArgs e)
    {
        if (importingMessage) return;
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Select a plain text message or simple EML", Filter = "Message files (*.txt;*.eml)|*.txt;*.eml", CheckFileExists = true };
        if (dialog.ShowDialog(this) != true) return;
        if (MessageBox.Show(this,"Read this selected file locally and replace the message text if supported? Do not import confidential passwords or codes. Attachments and HTML are unsupported.","Confirm message import",MessageBoxButton.YesNo,MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var generation = ++messageGeneration;
        importingMessage = true; MessageImportButton.IsEnabled = false;
        MessageStatus.Text = "Reading selected message file…";
        MessageFindings.ItemsSource = Array.Empty<MessageFinding>();
        try
        {
            var result = await Task.Run(() => MessageImport.ReadSelected(dialog.FileName));
            if (windowClosed || generation != messageGeneration) return;
            if (result.Text is not null) MessageText.Text = result.Text;
            MessageStatus.Text = result.Status;
        }
        catch (Exception) { if (!windowClosed && generation == messageGeneration) MessageStatus.Text = "Message import failed."; }
        finally { importingMessage = false; if (!windowClosed) MessageImportButton.IsEnabled = true; }
    }
    private void MessageEdited(object sender,System.Windows.Controls.TextChangedEventArgs e)
    {
        messageGeneration++;
        if (MessageFindings is null || MessageStatus is null) return;
        MessageFindings.ItemsSource = Array.Empty<MessageFinding>();
        MessageStatus.Text = "Text changed; review again.";
        if(LocalModelStatus is not null) LocalModelStatus.Text = "Text changed; model result cleared.";
    }
    private readonly System.Windows.Threading.DispatcherTimer snapshotTimer = new() { Interval = TimeSpan.FromMinutes(1) };
    private int snapshotGeneration;
    private void RecordMonitor(string area, string state)
    {
        if (!windowClosed && timeline.ObserveMonitor(area,state,DateTimeOffset.UtcNow)) RenderTimeline();
    }
    private void RenderTwinChoices()
    {
        var frames = twin.Frames;
        var selected = (TwinEarlier.SelectedItem as TwinFrame)?.Sequence;
        var earlier = frames.Skip(1).ToArray();
        TwinEarlier.ItemsSource = earlier;
        TwinEarlier.SelectedItem = earlier.FirstOrDefault(f=>f.Sequence==selected) ?? earlier.FirstOrDefault();
        RenderTwinComparison();
    }
    private void TwinSelectionChanged(object sender,System.Windows.Controls.SelectionChangedEventArgs e) => RenderTwinComparison();
    private void RenderTwinComparison()
    {
        if (TwinGrid is null || TwinStatus is null) return;
        var latest=twin.Frames.FirstOrDefault();
        RenderTwinVisual(latest);
        if (latest is null || TwinEarlier.SelectedItem is not TwinFrame earlier || earlier.Sequence>=latest.Sequence)
        {
            TwinGrid.ItemsSource=Array.Empty<TwinComparison>();
            TwinStatus.Text="Capture at least two snapshots to compare."; return;
        }
        try {
            TwinGrid.ItemsSource=DeviceTwin.Compare(earlier,latest);
            TwinStatus.Text=$"{earlier.Label} → {latest.Label} · {twin.Frames.Count} retained · memory only";
        } catch (ArgumentException) {
            TwinGrid.ItemsSource=Array.Empty<TwinComparison>(); TwinStatus.Text="Comparison unavailable; observation order is inconsistent.";
        }
    }
    private void ClearTwin(object sender,RoutedEventArgs e) { twin.Clear(); RenderTwinChoices(); }
    private void ApplyReviewPolicy(object sender,RoutedEventArgs e)
    {
        if (PolicyInterval.SelectedIndex is <0 or >2 || PolicyStorage.SelectedIndex is <0 or >3) return;
        var next=new ReviewPolicy(new[]{60,120,300}[PolicyInterval.SelectedIndex],new[]{5,10,15,20}[PolicyStorage.SelectedIndex]);
        if (next==reviewPolicy.Current) return;
        if (MessageBox.Show(this,$"Apply a {next.SnapshotSeconds/60}-minute interval and {next.LowStoragePercent}% storage advisory for this session? This does not enable monitoring or change Windows settings.","Confirm review policy",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes) return;
        if (reviewPolicy.Apply(next)) RenderPolicy();
    }
    private void UndoReviewPolicy(object sender,RoutedEventArgs e)
    {
        if (!reviewPolicy.CanUndo) return;
        if (MessageBox.Show(this,"Restore the previous Sentinel review settings? No Windows settings will change.","Undo review policy",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes) return;
        if (reviewPolicy.Undo()) RenderPolicy();
    }
    private void RenderPolicy()
    {
        var p=reviewPolicy.Current;
        PolicyInterval.SelectedIndex=Array.IndexOf(new[]{60,120,300},p.SnapshotSeconds);
        PolicyStorage.SelectedIndex=Array.IndexOf(new[]{5,10,15,20},p.LowStoragePercent);
        PolicyUndo.IsEnabled=reviewPolicy.CanUndo;
        PolicyStatus.Text=$"{p.SnapshotSeconds/60} minute(s) · {p.LowStoragePercent}% storage threshold · session only";
        // Only reconfigure an already-approved timer. Never opt in as a side effect.
        snapshotTimer.Interval=TimeSpan.FromSeconds(p.SnapshotSeconds);
        if (snapshotTimer.IsEnabled) {
            snapshotGeneration++; snapshotTimer.Stop(); snapshotTimer.Start();
            PeriodicStatus.Text=$"On · snapshot every {p.SnapshotSeconds/60} minute(s) while open; not real-time protection.";
        }
        RenderReview();
    }
    private void TogglePeriodicSnapshots(object sender,RoutedEventArgs e)
    {
        snapshotGeneration++;
        if (PeriodicOptIn.IsChecked == true)
        {
            snapshotTimer.Start();
            PeriodicStatus.Text = $"On · snapshot every {reviewPolicy.Current.SnapshotSeconds/60} minute(s) while this window is open; not real-time protection.";
            RecordMonitor("Periodic snapshots","Started");
        }
        else
        {
            snapshotTimer.Stop();
            PeriodicStatus.Text = "Off · only manual refresh. An in-flight periodic observation is discarded.";
            RecordMonitor("Periodic snapshots","Stopped");
            if (capturing && current is not null) CaptureStatus.Text = $"Last snapshot: {current.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC · periodic capture stopped";
        }
    }
    private static string Count<T>(Probe<T> p) => p.Complete ? p.Items.Count.ToString("N0") : p.Items.Count == 0 ? "Unknown" : $"{p.Items.Count:N0}+";
}
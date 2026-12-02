using System.Windows;
using Sentinel.Core;
namespace Sentinel.Desktop;

public partial class MainWindow : Window
{
    private Snapshot? current, baseline;
    private bool capturing;
    private readonly SessionTimeline timeline = new();
    private void ClearTimeline(object sender, RoutedEventArgs e) { timeline.Clear(); RenderTimeline(); }
    private void RenderTimeline() { TimelineGrid.ItemsSource = timeline.Entries; TimelineStatus.Text = $"{timeline.Entries.Count} records · {timeline.Discarded} older records discarded · memory only"; }
    public MainWindow() => InitializeComponent();
    private async void OnLoaded(object sender, RoutedEventArgs e) => await Capture();
    private async void Refresh(object sender, RoutedEventArgs e) => await Capture();
    private void SaveBaseline(object sender, RoutedEventArgs e)
    {
        if (current is null || capturing) return;
        baseline = current;
        ChangesGrid.ItemsSource = Array.Empty<Change>();
        BaselineStatus.Text = $"Baseline saved in this session: {baseline.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC. Refresh to compare.";
    }
    private async Task Capture()
    {
        if (capturing) return;
        capturing = true; RefreshButton.IsEnabled = false; BaselineButton.IsEnabled = false;
        CaptureStatus.Text = "Reading supported system information…";
        try {
            var result = await Task.Run(SnapshotReader.Capture);
            timeline.Add(current, result);
            RenderTimeline();
            PassportGrid.ItemsSource = result.Passports;
            current = result;
            AppsGrid.ItemsSource = result.Applications.Items; ProcessGrid.ItemsSource = result.Processes.Items;
            NetworkGrid.ItemsSource = result.Connections.Items; DriveGrid.ItemsSource = result.Drives.Items;
            AppsCount.Text = Count(result.Applications); ProcessCount.Text = Count(result.Processes);
            ConnectionCount.Text = Count(result.Connections); DriveCount.Text = Count(result.Drives);
            AppsStatus.Text = result.Applications.Status; ProcessStatus.Text = result.Processes.Status;
            ConnectionStatus.Text = result.Connections.Status; DriveStatus.Text = result.Drives.Status;
            if (baseline is not null) {
                var changes = SnapshotDiff.Compare(baseline, result);
                ChangesGrid.ItemsSource = changes;
                BaselineStatus.Text = $"{changes.Count} comparison records since {baseline.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC. Review the Changes tab.";
            }
            CaptureStatus.Text = $"Last snapshot: {result.CapturedAt:yyyy-MM-dd HH:mm:ss} UTC · not continuous protection";
        } catch (Exception) {
            CaptureStatus.Text = "Snapshot failed. Previous values, if any, are stale; refresh to retry.";
        } finally {
            capturing = false; RefreshButton.IsEnabled = true; BaselineButton.IsEnabled = current is not null;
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
    private static string Count<T>(Probe<T> p) => p.Complete ? p.Items.Count.ToString("N0") : p.Items.Count == 0 ? "Unknown" : $"{p.Items.Count:N0}+";
}
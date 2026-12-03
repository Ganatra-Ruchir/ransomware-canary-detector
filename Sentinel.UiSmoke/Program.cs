using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Sentinel.Desktop;

internal static class Program
{
    private static void Check(bool ok, string label)
    {
        if (!ok) throw new InvalidOperationException(label);
        Console.WriteLine("PASS " + label);
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 1) return 2;
        var output = Path.GetFullPath(args[0]);
        Directory.CreateDirectory(output);
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        var window = new MainWindow();
        window.Loaded += async (_, _) =>
        {
            try
            {
                await Exercise(window, output);
                window.Close();
                app.Shutdown(0);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex);
                window.Close();
                app.Shutdown(1);
            }
        };
        return app.Run(window);
    }

    private static T Named<T>(Window window, string name) where T : FrameworkElement =>
        window.FindName(name) as T ?? throw new InvalidOperationException("Missing control: " + name);

    private static async Task Settle(Window window)
    {
        window.UpdateLayout();
        await window.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle);
        await Task.Delay(80);
        window.UpdateLayout();
    }

    private static async Task Exercise(MainWindow window, string output)
    {
        var status = Named<TextBlock>(window, "CaptureStatus");
        var deadline = DateTime.UtcNow.AddSeconds(45);
        while (!status.Text.StartsWith("Last snapshot:", StringComparison.Ordinal) && DateTime.UtcNow < deadline)
        {
            if (status.Text.StartsWith("Snapshot failed", StringComparison.Ordinal)) break;
            await Task.Delay(100);
        }
        Check(status.Text.StartsWith("Last snapshot:", StringComparison.Ordinal), "actual window initial snapshot");
        var baseline = Named<Button>(window, "BaselineButton");
        Check(baseline.IsEnabled, "baseline control enabled after snapshot");
        baseline.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"BaselineStatus").Text.Contains("Baseline saved"), "save baseline UI action");
        var tabs = Named<TabControl>(window,"Pages");
        Check(tabs.Items.Count >= 10, "native feature tabs exist");
        Named<Button>(window,"NavScan").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Equals(((TabItem)tabs.SelectedItem).Header,"Malware scan"),"top scan navigation routes to native page");
        Named<Button>(window,"NavHome").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Equals(((TabItem)tabs.SelectedItem).Header,"Overview"),"top home navigation routes to overview");
        foreach (var size in new[] { (1120d,780d), (800d,600d) })
        {
            window.Width = size.Item1; window.Height = size.Item2;
            foreach (TabItem tab in tabs.Items)
            {
                tabs.SelectedItem = tab;
                await Settle(window);
                Check(tab.IsSelected && tab.Content is FrameworkElement content &&
                    content.IsVisible && content.ActualWidth > 0 && content.ActualHeight > 0,
                    "visible tab " + tab.Header + " at " + size.Item1);
            }
        }
        window.Width=1120; window.Height=780;
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Overview"));
        await Settle(window);
        Check(Named<DataGrid>(window,"SecurityGrid").Items.Count==4,"Windows security provider rows rendered");
        Check(Named<TextBlock>(window,"ReviewSummary").Text.Contains("not a safety verdict"),"review panel discloses limits");
        var periodic=Named<CheckBox>(window,"PeriodicOptIn");
        Check(periodic.IsChecked==false,"periodic observation opt-in by default");
        Check(!Named<Button>(window,"PolicyUndo").IsEnabled && Named<TextBlock>(window,"PolicyStatus").Text.Contains("10%"),"review policy starts with default threshold and no undo");
        periodic.IsChecked=true; periodic.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"PeriodicStatus").Text.StartsWith("On"),"periodic observation explicitly enabled");
        periodic.IsChecked=false; periodic.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"PeriodicStatus").Text.StartsWith("Off"),"periodic observation explicitly stopped");
        Check(Named<StackPanel>(window,"VisualMemory").Children.Count>0 && Named<StackPanel>(window,"VisualNetwork").Children.Count>0,"snapshot produces chart panels");
        var motion=Named<CheckBox>(window,"VisualMotion");
        motion.IsChecked=false;motion.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(!Named<NetworkOrbitView>(window,"NetworkOrbit").Motion,"globe animation can be disabled");
        Check(Named<TextBlock>(window,"HomeMatches").Text=="—" && Named<TextBlock>(window,"HomeReviewed").Text=="—","no fabricated scan metrics before scanning");
        Check(Named<TextBlock>(window,"HomeTwinCounts").Text.Contains("processes"),"home twin from actual snapshot");
        Check(Named<TextBlock>(window,"HomeMapStatus").Text=="No locations imported","home map no invented locations");
        Capture(window,Path.Combine(output,"overview.png"));
        window.Width=1600;window.Height=900;await Settle(window);
        Capture(window,Path.Combine(output,"overview-wide.png"));
        window.Width=800;window.Height=600;await Settle(window);
        Check(Named<System.Windows.Controls.Primitives.UniformGrid>(window,"HomeHeroes").Columns==1,"compact hero layout reflows");
        Capture(window,Path.Combine(output,"overview-compact.png"));
        window.Width=1120;window.Height=780;await Settle(window);
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Internet"));
        await Settle(window);
        Named<TabControl>(window,"NetworkViews").SelectedIndex=1;
        await Settle(window);
        Check(Named<TextBlock>(window,"UdpStatus").Text.Contains("endpoints"),"UDP observation coverage rendered");
        Capture(window,Path.Combine(output,"udp.png"));
        Named<TabControl>(window,"NetworkViews").SelectedIndex=2;
        await Settle(window);
        Check(Named<DataGrid>(window,"MapRows").Items.Count==0 && Named<TextBlock>(window,"MapStatus").Text.Contains("0 matched"),"peer map has no fabricated coordinates");
        Capture(window,Path.Combine(output,"peer-map.png"));
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Storage"));
        await Settle(window);
        Named<TabControl>(window,"StorageViews").SelectedIndex=1;
        await Settle(window);
        Check(Named<Button>(window,"StorageInspect").IsEnabled && !Named<Button>(window,"StorageCancel").IsEnabled,"storage scan starts only on selection");
        Capture(window,Path.Combine(output,"storage-review.png"));
        Named<TabControl>(window,"StorageViews").SelectedIndex=2;
        await Settle(window);
        Check(Named<Button>(window,"DuplicateStart").IsEnabled && !Named<Button>(window,"DuplicateCancel").IsEnabled,"duplicate comparison requires explicit selection");
        Capture(window,Path.Combine(output,"compare-files.png"));
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Malware scan"));
        await Settle(window);
        Check(Named<CheckBox>(window,"MalwareProvider").IsChecked==false && !Named<Button>(window,"MalwareCancel").IsEnabled && !Named<Button>(window,"MalwareIsolate").IsEnabled,"malware provider opt-in and isolation disabled without evidence");
        Check(Named<Button>(window,"MalwareFolder").IsEnabled,"folder scan available");
        Check(Named<Button>(window,"MalwareWatchStart").IsEnabled && !Named<Button>(window,"MalwareWatchStop").IsEnabled,"folder watch opt-in only");
        Check(!Named<Button>(window,"MalwareFeedStop").IsEnabled && !Named<Button>(window,"MalwareVaultSave").IsEnabled,"feed disabled by default and vault requires detection");
        Check(!Named<Button>(window,"MalwareModelEvaluate").IsEnabled,"external evaluation requires trained model");
        Capture(window,Path.Combine(output,"malware-scan.png"));
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Messages"));
        await Settle(window);
        Named<TextBox>(window,"MessageText").Text="Urgent: send your password immediately. https://example.com";
        Named<Button>(window,"MessageReviewButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"MessageStatus").Text.Contains("observations"),"message review UI action");
        Check(Named<DataGrid>(window,"MessageFindings").Items.Count>=2,"message evidence rendered");
        await Settle(window);
        Named<Button>(window,"LocalModelReviewButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"LocalModelStatus").Text.Contains("not independently validated",StringComparison.OrdinalIgnoreCase),"experimental model result discloses benchmark limitations");
        await Settle(window);
        Capture(window,Path.Combine(output,"messages.png"));
        Check(Named<Button>(window,"MessageImportButton").IsEnabled,"message file import available");
        Named<TextBox>(window,"MessageText").Text="Different message";
        Check(Named<DataGrid>(window,"MessageFindings").Items.Count==0,"editing message invalidates prior findings");
        Check(Named<TextBlock>(window,"MessageStatus").Text.Contains("review again"),"stale message review explicitly disclosed");
        Named<Button>(window,"MessageClearButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBox>(window,"MessageText").Text.Length==0 && Named<DataGrid>(window,"MessageFindings").Items.Count==0,"clear message UI action");
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Folders"));
        await Settle(window);
        Check(Named<Button>(window,"FolderStart").IsEnabled && !Named<Button>(window,"FolderStop").IsEnabled,"folder monitoring opt-in by default");
        Capture(window,Path.Combine(output,"folders.png"));
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Recovery"));
        await Settle(window);
        Check(Named<Button>(window,"BatchCopyButton").IsEnabled && !Named<Button>(window,"BatchCancel").IsEnabled,"batch recovery requires explicit action");
        Capture(window,Path.Combine(output,"recovery.png"));
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Timeline"));
        await Settle(window);
        Named<Button>(window,"TimelineClearButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<TextBlock>(window,"TimelineStatus").Text.StartsWith("0 records"),"clear timeline UI action");
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Passports"));
        await Settle(window);
        var passports=Named<DataGrid>(window,"PassportGrid");
        Check(!Named<Button>(window,"ProcessReviewButton").IsEnabled,"process executable review requires selection");
        var own=passports.Items.Cast<Sentinel.Core.ProcessPassport>().Single(p=>p.Pid==Environment.ProcessId);
        passports.SelectedItem=own;
        Check(Named<Button>(window,"ProcessReviewButton").IsEnabled,"known process identity enables explicit review");
        Check(own.Behavior is { Samples: > 0 } && Named<TextBlock>(window,"BehaviorDetails").Text.Contains("consecutive samples"),"current process session behavior visible");
        Capture(window,Path.Combine(output,"passports.png"));
        Named<Button>(window,"ClearBehaviorButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(passports.Items.Cast<Sentinel.Core.ProcessPassport>().All(p=>p.Behavior is null),"clear behavior history UI action");
        passports.SelectedItem=null;
        Check(!Named<Button>(window,"ProcessReviewButton").IsEnabled,"clearing process selection disables review");
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Timeline"));
        await Settle(window);
        var historyTabs = Named<TabControl>(window,"TimelineViews");
        historyTabs.SelectedIndex = 1;
        await Settle(window);
        Check(Named<DataGrid>(window,"HistoryGrid").Items.Count>=1,"aggregate history populated from actual snapshot");
        Capture(window,Path.Combine(output,"history.png"));
        var refresh=Named<Button>(window,"RefreshButton");
        refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var refreshDeadline=DateTime.UtcNow.AddSeconds(45);
        while (!refresh.IsEnabled && DateTime.UtcNow<refreshDeadline) await Task.Delay(100);
        Check(refresh.IsEnabled && status.Text.StartsWith("Last snapshot:",StringComparison.Ordinal),"second actual snapshot completed");
        historyTabs.SelectedIndex=2;
        await Settle(window);
        Check(Named<ComboBox>(window,"TwinEarlier").Items.Count>=1 && Named<DataGrid>(window,"TwinGrid").Items.Count>=9,"actual device snapshot comparison rendered");
        Check(Named<TextBlock>(window,"TwinVisualStatus").Text.Contains("processes"),"3D scene uses retained frame");
        Named<DeviceTwinScene>(window,"TwinScene").Angle=60;
        Check(Named<DeviceTwinScene>(window,"TwinScene").Angle==60,"3D device rotation");
        Capture(window,Path.Combine(output,"digital-twin.png"));
        historyTabs.SelectedIndex=3;
        await Settle(window);
        Capture(window,Path.Combine(output,"incident-workflow.png"));
        historyTabs.SelectedIndex=1;
        await Settle(window);
        Named<Button>(window,"HistoryClear").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check(Named<DataGrid>(window,"HistoryGrid").Items.Count==0,"clear aggregate history UI action");
        tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,"Updates"));
        await Settle(window);
        Check(Named<CheckBox>(window,"UpdateOptIn").IsChecked==false && Named<TextBlock>(window,"UpdateStatus").Text.Contains("off"),"update network requests opt-in by default");
        Capture(window,Path.Combine(output,"updates.png"));
        Console.WriteLine("WPF smoke completed; screenshots are rendered client area, not an interactive desktop usability audit.");
    }

    private static void Capture(Window window,string path)
    {
        var root=(FrameworkElement)window.Content;
        var w=(int)Math.Ceiling(root.ActualWidth); var h=(int)Math.Ceiling(root.ActualHeight);
        Check(w>100 && h>100,"capture has valid client dimensions");
        var bitmap=new RenderTargetBitmap(w,h,96,96,PixelFormats.Pbgra32);
        bitmap.Render(root);
        var pixels=new byte[w*h*4];
        bitmap.CopyPixels(pixels,w*4,0);
        var first=BitConverter.ToUInt32(pixels,0);
        Check(Enumerable.Range(0,w*h).Any(i=>BitConverter.ToUInt32(pixels,i*4)!=first),"rendered capture is not a uniform blank image");
        var png=new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bitmap));
        using var file=File.Create(path);
        png.Save(file);
        Console.WriteLine("CAPTURE "+Path.GetFileName(path));
    }
}

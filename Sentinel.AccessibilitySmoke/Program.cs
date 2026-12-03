using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Sentinel.Desktop;

internal static class Program
{
    private static void Require(bool result,string label)
    {
        if(!result) throw new InvalidOperationException(label);
        Console.WriteLine("PASS "+label);
    }
    [STAThread]
    private static int Main()
    {
        var app=new Application { ShutdownMode=ShutdownMode.OnExplicitShutdown };
        var window=new MainWindow();
        window.Loaded+=async (_,_)=>{
            try { await Exercise(window); window.Close(); app.Shutdown(0); }
            catch(Exception e) { Console.Error.WriteLine(e); window.Close(); app.Shutdown(1); }
        };
        return app.Run(window);
    }
    private static T Named<T>(Window w,string name) where T:FrameworkElement =>
        w.FindName(name) as T ?? throw new InvalidOperationException("Missing "+name);
    private static async Task Settle(Window w)
    {
        w.UpdateLayout();
        await w.Dispatcher.InvokeAsync(()=>{},DispatcherPriority.ApplicationIdle);
        await Task.Delay(80); w.UpdateLayout();
    }
    private static void Inspect(Control control,PatternInterface pattern,string label)
    {
        Require(control.IsVisible && control.IsEnabled && control.Focusable && control.IsTabStop,label+" visible, enabled, keyboard tab stop");
        var peer=UIElementAutomationPeer.CreatePeerForElement(control);
        Require(peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()),label+" nonempty automation name");
        Require(peer?.GetPattern(pattern) is not null,label+" expected automation pattern "+pattern);
    }
    private static async Task Exercise(MainWindow w)
    {
        var status=Named<TextBlock>(w,"CaptureStatus");
        var until=DateTime.UtcNow.AddSeconds(45);
        while(!status.Text.StartsWith("Last snapshot:",StringComparison.Ordinal) && DateTime.UtcNow<until)
        {
            if(status.Text.StartsWith("Snapshot failed",StringComparison.Ordinal))break;
            await Task.Delay(100);
        }
        Require(status.Text.StartsWith("Last snapshot:",StringComparison.Ordinal),"actual initial snapshot");
        var tabs=Named<TabControl>(w,"Pages");
        async Task Select(string name)
        {
            tabs.SelectedItem=tabs.Items.Cast<TabItem>().Single(t=>Equals(t.Header,name));
            await Settle(w);
        }
        foreach(var size in new[]{(1120d,780d),(800d,600d)})
        {
            w.Width=size.Item1;w.Height=size.Item2;
            await Select("Overview");
            Inspect(Named<Button>(w,"NavHome"),PatternInterface.Invoke,"home navigation");
            Inspect(Named<Button>(w,"NavScan"),PatternInterface.Invoke,"scan navigation");
            Inspect(Named<Button>(w,"RefreshButton"),PatternInterface.Invoke,"refresh");
            Inspect(Named<Button>(w,"BaselineButton"),PatternInterface.Invoke,"baseline");
            Inspect(Named<CheckBox>(w,"PeriodicOptIn"),PatternInterface.Toggle,"periodic consent");
            await Select("Malware scan");
            Inspect(Named<Button>(w,"MalwareStart"),PatternInterface.Invoke,"file scan");
            Inspect(Named<Button>(w,"MalwareFolder"),PatternInterface.Invoke,"folder scan");
            Inspect(Named<CheckBox>(w,"MalwareProvider"),PatternInterface.Toggle,"malware provider consent");
            await Select("Messages");
            Inspect(Named<TextBox>(w,"MessageText"),PatternInterface.Value,"message input");
            Inspect(Named<Button>(w,"MessageReviewButton"),PatternInterface.Invoke,"message review");
            await Select("Updates");
            Inspect(Named<CheckBox>(w,"UpdateOptIn"),PatternInterface.Toggle,"update consent");
        }
        await Select("Overview");
        var refresh=Named<Button>(w,"RefreshButton");
        w.Activate(); await Settle(w);
        Require(w.IsActive,"window activated for keyboard focus test");
        Require(refresh.Focus() && Keyboard.FocusedElement==refresh,"refresh receives keyboard focus");
        Require(refresh.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next)) &&
            Keyboard.FocusedElement is not null && Keyboard.FocusedElement!=refresh,"keyboard focus moves to another control");
        Console.WriteLine("Accessibility smoke only: selected automation names, patterns and keyboard navigation; not a screen-reader, contrast, high-DPI or independent accessibility audit.");
    }
}

using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Sentinel.Core;
namespace Sentinel.Desktop;

public partial class MainWindow
{
    private void ConfigureHome()
    {
        HomeVersion.Text="v"+(typeof(MainWindow).Assembly.GetName().Version?.ToString(3)??"unknown")+" · unsigned preview";
        Pages.SelectionChanged+=(_,e)=>{if(ReferenceEquals(e.Source,Pages)){SyncHomeNavigation();RefreshHomeScan();}};
        TimelineViews.SelectionChanged+=(_,e)=>{if(ReferenceEquals(e.Source,TimelineViews))SyncHomeNavigation();};
        SyncHomeNavigation();
        RefreshHomeScan();
    }
    private void NavigateHomePage(object sender,RoutedEventArgs e)
    {if(sender is Button b&&b.Tag is string target)GoHomePage(target);}
    private void NavigateMoreTools(object sender,SelectionChangedEventArgs e)
    {
        if(MoreTools is null||Pages is null)return;
        if(MoreTools.SelectedItem is ComboBoxItem item&&item.Tag is string target)
        {GoHomePage(target);MoreTools.SelectedIndex=0;}
    }
    private void GoHomePage(string target)
    {
        var parts=target.Split(':',2);var tab=Pages.Items.OfType<TabItem>().FirstOrDefault(t=>Equals(t.Header,parts[0]));
        if(tab is null)return;
        Pages.SelectedItem=tab;
        if(parts.Length==2&&int.TryParse(parts[1],out var index))
        {
            if(parts[0]=="Timeline"&&index>=0&&index<TimelineViews.Items.Count)TimelineViews.SelectedIndex=index;
            if(parts[0]=="Internet"&&index>=0&&index<NetworkViews.Items.Count)NetworkViews.SelectedIndex=index;
        }
        SyncHomeNavigation();
    }
    private void SyncHomeNavigation()
    {
        if(Pages.SelectedItem is not TabItem tab||HomeNavigation is null)return;
        string current=tab.Header?.ToString()??"";
        if(current=="Timeline")current+=":"+TimelineViews.SelectedIndex;
        foreach(var b in HomeNavigation.Children.OfType<Button>())
        {
            bool selected=Equals(b.Tag,current);
            b.Background=selected?new SolidColorBrush(Color.FromRgb(112,37,53)):Brushes.Transparent;
            b.Foreground=selected?Brushes.White:new SolidColorBrush(Color.FromRgb(48,37,41));
            System.Windows.Automation.AutomationProperties.SetHelpText(b,selected?"Current page":"Open page");
        }
    }
    private void ResizeOverview(object sender,SizeChangedEventArgs e)
    {
        if(HomeKpis is null||HomeHeroes is null||HomeCharts is null)return;
        double w=e.NewSize.Width;
        HomeKpis.Columns=w>=920?5:w>=580?3:2;
        HomeHeroes.Columns=w>=920?3:1;
        HomeCharts.Columns=w>=1380?5:w>=920?3:w>=580?2:1;
    }
    private void RotateHomeTwin(object sender,RoutedPropertyChangedEventArgs<double> e)
    {if(HomeTwin is not null)HomeTwin.Angle=e.NewValue;}
    private void HomeChooseFiles(object sender,RoutedEventArgs e)
    {GoHomePage("Malware scan");StartMalwareScan(sender,e);}
    private void HomeChooseFolder(object sender,RoutedEventArgs e)
    {GoHomePage("Malware scan");StartMalwareFolder(sender,e);}
    private void RefreshHomeScan()
    {
        if(HomeMatches is null||MalwareGrid is null)return;
        var rows=MalwareGrid.ItemsSource?.OfType<MalwareScanRow>().ToArray();
        HomeReviewed.Text=rows is null?"—":rows.Count(x=>x.Bytes.HasValue).ToString("N0");
        HomeMatches.Text=rows is null?"—":rows.Count(x=>x.Status is "Provider detection" or "Signed hash match" or "Supplied deny-list match").ToString("N0");
        HomeReviewedStatus.Text=rows is null?"No retained scan":"Retained rows with bytes read";
        HomeMatchesStatus.Text=rows is null?"No retained scan":"Matches are not safety verdicts";
        HomeFileScan.IsEnabled=HomeFolderScan.IsEnabled=!malwareBusy;
    }
    private void RefreshHomeIncident(IReadOnlyList<IncidentContextRow> incidents)
    {
        var latest=incidents.FirstOrDefault();
        HomeIncidentFlow.SetIncident(latest);
        HomeIncidentStatus.Text=latest is null?"No retained incident observation.":"Latest: "+latest.Trigger+" · "+incidents.Count+" retained";
    }
}

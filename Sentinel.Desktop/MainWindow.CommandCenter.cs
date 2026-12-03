using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Sentinel.Core;
namespace Sentinel.Desktop;

public partial class MainWindow
{
    private readonly List<DeviceHistoryPoint> visualHistory=new();
    private void RenderCommandCenter(Snapshot snapshot)
    {
        visualHistory.Add(DeviceHistoryPoint.FromSnapshot(snapshot));
        if(visualHistory.Count>12)visualHistory.RemoveAt(0);
        var v=DashboardProjection.Build(snapshot,visualHistory);
        DrawBars(VisualMemory,v.Memory,false);
        DrawNetworkMix(VisualNetwork,v.Network);
        DrawBars(VisualStorage,v.Storage,true);
        DrawBars(VisualPublishers,v.Publishers,false);
        DrawTrend(VisualTrend,v.Trend);
        VisualUdp.Text=snapshot.Udp is null?"—":Count(snapshot.Udp);
        VisualUdpStatus.Text=snapshot.Udp?.Status??"Unavailable";
        NetworkOrbit.Update(snapshot.Connections.Items.Count,snapshot.Udp?.Items.Count,snapshot.Connections.Complete);
        RenderPeerMap();
        VisualSnapshot.Text=$"Observed {snapshot.CapturedAt.ToLocalTime():HH:mm:ss} · local snapshot";
    }
    private static readonly Brush AccentBrush=new SolidColorBrush(Color.FromRgb(48,94,153));
    private static readonly Brush MutedBrush=new SolidColorBrush(Color.FromRgb(74,90,108));
    private static TextBlock Label(string text,double size=12)=>new(){Text=text,FontSize=size,Foreground=MutedBrush,TextWrapping=TextWrapping.Wrap};
    private static void DrawBars(StackPanel host,VisualPanel p,bool percent)
    {
        host.Children.Clear();
        host.Children.Add(Label(p.Detail));
        if(p.Rows.Count==0){host.Children.Add(Label("No usable observations."));return;}
        double max=percent?100:Math.Max(1,p.Rows.Max(x=>x.Value));
        foreach(var row in p.Rows)
        {
            var line=new Grid{Margin=new Thickness(0,7,0,0)};
            line.ColumnDefinitions.Add(new(){Width=new GridLength(1,GridUnitType.Star)});
            line.ColumnDefinitions.Add(new(){Width=GridLength.Auto});
            var name=Label(row.Label);name.TextTrimming=TextTrimming.CharacterEllipsis;name.TextWrapping=TextWrapping.NoWrap;name.ToolTip=row.Label;
            var number=Label(row.Display);number.FontWeight=FontWeights.SemiBold;number.Margin=new Thickness(8,0,0,0);Grid.SetColumn(number,1);
            line.Children.Add(name);line.Children.Add(number);host.Children.Add(line);
            var bar=new Grid{Height=6,Margin=new Thickness(0,3,0,0),Background=new SolidColorBrush(Color.FromRgb(233,238,244))};
            double share=Math.Clamp(row.Value/max,0,1);
            bar.ColumnDefinitions.Add(new(){Width=new GridLength(share,GridUnitType.Star)});
            bar.ColumnDefinitions.Add(new(){Width=new GridLength(1-share,GridUnitType.Star)});
            if(share>0)bar.Children.Add(new Border{Background=AccentBrush,CornerRadius=new CornerRadius(3)});
            host.Children.Add(bar);
        }
    }
    private static void DrawNetworkMix(StackPanel host,VisualPanel p)
    {
        host.Children.Clear();host.Children.Add(Label(p.Detail));
        double total=p.Rows.Sum(x=>x.Value);
        if(total<=0){host.Children.Add(Label("No observed TCP states."));return;}
        var palette=new[]{Color.FromRgb(48,94,153),Color.FromRgb(89,135,173),Color.FromRgb(129,166,192),Color.FromRgb(165,186,209),Color.FromRgb(99,111,137),Color.FromRgb(186,198,212)};
        var ring=new Canvas{Width=124,Height=124};
        double angle=-90;
        for(int i=0;i<p.Rows.Count;i++)
        {
            var row=p.Rows[i];double sweep=360*row.Value/total;
            var brush=new SolidColorBrush(palette[i%palette.Length]);
            if(sweep>=359.999)
            {
                var circle=new Ellipse{Width=100,Height=100,Stroke=brush,StrokeThickness=18};
                Canvas.SetLeft(circle,12);Canvas.SetTop(circle,12);ring.Children.Add(circle);
            }
            else if(sweep>0)
            {
                Point At(double a)=>new(62+50*Math.Cos(a*Math.PI/180),62+50*Math.Sin(a*Math.PI/180));
                var segment=new PathFigure{StartPoint=At(angle)};
                segment.Segments.Add(new ArcSegment(At(angle+sweep),new Size(50,50),0,sweep>180,SweepDirection.Clockwise,true));
                var geometry=new PathGeometry();geometry.Figures.Add(segment);
                ring.Children.Add(new System.Windows.Shapes.Path{Data=geometry,Stroke=brush,StrokeThickness=18,ToolTip=row.Label+" "+row.Display});
            }
            angle+=sweep;
        }
        var number=new TextBlock{Text=total.ToString("N0"),FontSize=20,FontWeight=FontWeights.SemiBold,Width=124,TextAlignment=TextAlignment.Center};
        Canvas.SetTop(number,47);ring.Children.Add(number);
        host.Children.Add(ring);
        for(int i=0;i<p.Rows.Count;i++)
        {
            var row=p.Rows[i];var line=new DockPanel{Margin=new Thickness(0,2,0,0)};
            var swatch=new Border{Width=8,Height=8,Background=new SolidColorBrush(palette[i%palette.Length]),Margin=new Thickness(0,0,6,0)};
            DockPanel.SetDock(swatch,Dock.Left);line.Children.Add(swatch);
            var count=Label(row.Display);DockPanel.SetDock(count,Dock.Right);line.Children.Add(count);
            line.Children.Add(Label(row.Label));host.Children.Add(line);
        }
    }
    private static void DrawTrend(StackPanel host,VisualPanel p)
    {
        host.Children.Clear();host.Children.Add(Label(p.Detail));
        var rows=p.Rows;
        if(rows.Count==0||rows.All(x=>x.Value<0)){host.Children.Add(Label("No complete TCP samples yet."));return;}
        var c=new Canvas{Width=260,Height=104};
        double max=Math.Max(1,rows.Max(x=>x.Value));
        Point? last=null;
        for(int i=0;i<rows.Count;i++)
        {
            var row=rows[i];if(row.Value<0){last=null;continue;}
            double x=10+i*240d/Math.Max(1,rows.Count-1),y=90-row.Value/max*76;
            if(last is Point prior)c.Children.Add(new Line{X1=prior.X,Y1=prior.Y,X2=x,Y2=y,Stroke=AccentBrush,StrokeThickness=2});
            var marker=new Ellipse{Width=7,Height=7,Fill=AccentBrush,ToolTip=row.Label+" · "+row.Display};
            Canvas.SetLeft(marker,x-3.5);Canvas.SetTop(marker,y-3.5);c.Children.Add(marker);last=new Point(x,y);
        }
        host.Children.Add(new Viewbox{Stretch=Stretch.Uniform,MaxHeight=110,Child=c});
        host.Children.Add(Label(string.Join(" · ",rows.Select(x=>x.Label+" "+x.Display))));
    }
    private void ToggleVisualMotion(object sender,RoutedEventArgs e)
    {if(NetworkOrbit is not null)NetworkOrbit.Motion=VisualMotion.IsChecked==true;}
    private void OpenScanFromOverview(object sender,RoutedEventArgs e)
    {Pages.SelectedItem=Pages.Items.Cast<TabItem>().First(t=>Equals(t.Header,"Malware scan"));}
    private void OpenNetworkFromOverview(object sender,RoutedEventArgs e)
    {Pages.SelectedItem=Pages.Items.Cast<TabItem>().First(t=>Equals(t.Header,"Internet"));}
}

// A schematic globe, not geolocation. Rotation is cosmetic and never implies live traffic.
public sealed class NetworkOrbitView:FrameworkElement
{
    private readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromMilliseconds(80)};
    private double phase;
    private int tcp;private int? udp;private bool complete,observed,motion;
    public bool Motion{get=>motion;set{motion=value;UpdateTimer();InvalidateVisual();}}
    public NetworkOrbitView()
    {
        timer.Tick+=(_,_)=>{phase=(phase+0.035)%(Math.PI*2);InvalidateVisual();};
        Loaded+=(_,_)=>UpdateTimer();
        Unloaded+=(_,_)=>timer.Stop();
        IsVisibleChanged+=(_,_)=>UpdateTimer();
    }
    private void UpdateTimer()
    {if(IsLoaded&&IsVisible&&motion&&SystemParameters.ClientAreaAnimation)timer.Start();else timer.Stop();}
    public void Update(int t,int? u,bool full)
    {tcp=t;udp=u;complete=full;observed=true;InvalidateVisual();}
    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double radius=Math.Max(1,Math.Min(ActualWidth,ActualHeight)*0.34);
        var center=new Point(ActualWidth/2,ActualHeight/2);
        var blue=new SolidColorBrush(Color.FromRgb(48,94,153));
        var pale=new SolidColorBrush(Color.FromRgb(204,219,236));
        var pen=new Pen(pale,1);
        dc.DrawEllipse(new SolidColorBrush(Color.FromRgb(238,244,251)),new Pen(blue,1.4),center,radius,radius);
        foreach(double y in new[]{-.55,0,.55})
        {
            double ry=radius*Math.Sqrt(1-y*y);
            dc.DrawEllipse(null,pen,new Point(center.X,center.Y+y*radius),ry,ry*.12);
        }
        for(int i=0;i<4;i++)
        {
            double w=Math.Max(1,radius*Math.Abs(Math.Cos(phase+i*Math.PI/4)));
            dc.DrawEllipse(null,pen,center,w,radius);
        }
        dc.DrawEllipse(null,new Pen(blue,1){DashStyle=DashStyles.Dash},center,radius*1.25,radius*1.25);
        dc.DrawEllipse(blue,null,center,4,4);
        if(!observed)return;
        // Fixed positions are protocol categories, not geographic coordinates or peers.
        if(tcp>0)dc.DrawEllipse(blue,null,new Point(center.X-radius*1.25,center.Y),complete?6:4,complete?6:4);
        if(udp is >0)dc.DrawEllipse(blue,null,new Point(center.X+radius*1.25,center.Y),6,6);
    }
}

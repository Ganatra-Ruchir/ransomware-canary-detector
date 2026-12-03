using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Media3D;
using System.Windows.Threading;
using Sentinel.Core;
namespace Sentinel.Desktop;

public partial class MainWindow
{
    private IReadOnlyDictionary<string,PeerLocation> importedLocations=new Dictionary<string,PeerLocation>();
    private async void ImportPeerLocations(object sender,RoutedEventArgs e)
    {
        var dialog=new Microsoft.Win32.OpenFileDialog{Title="Import offline IP coordinates CSV",Filter="CSV|*.csv"};
        if(dialog.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,"Use this local file to match observed TCP peer addresses? Coordinates are supplied by you, not independently verified. No IPs or coordinates are uploaded. Locations remain in memory.","Confirm offline map",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        MapImport.IsEnabled=false;
        try
        {
            var result=await Task.Run(()=>{
                var bytes=MalwareScope.ReadSmallFile(dialog.FileName,PeerMap.MaxBytes);
                return bytes is null?null:PeerMap.Parse(new System.Text.UTF8Encoding(false,true).GetString(bytes));
            });
            if(windowClosed)return;
            if(result is null){MapStatus.Text="Invalid CSV; previous locations retained. Required: ip,latitude,longitude.";return;}
            importedLocations=result;RenderPeerMap();
        }
        catch(Exception){if(!windowClosed)MapStatus.Text="Map import failed; previous locations retained.";}
        finally{if(!windowClosed)MapImport.IsEnabled=true;}
    }
    private void ClearPeerLocations(object sender,RoutedEventArgs e)
    {importedLocations=new Dictionary<string,PeerLocation>();RenderPeerMap();}
    private void RenderPeerMap()
    {
        if(current is null){PeerMapGraphic.SetPoints(Array.Empty<MappedPeer>());MapRows.ItemsSource=null;MapStatus.Text="No snapshot yet.";return;}
        var map=PeerMap.Build(current.Connections,importedLocations);
        PeerMapGraphic.SetPoints(map.Points);MapRows.ItemsSource=map.Points;
        NetworkOrbit.SetLocations(map.Points);
        HomeMapStatus.Text=importedLocations.Count==0?"No locations imported":$"{map.MappedEndpoints} matched endpoint rows · imported";
        MapStatus.Text=$"{map.MappedEndpoints} matched endpoint rows · {map.UnmappedEndpoints} unmapped or non-public rows · {map.OmittedPoints} matched locations omitted by display cap. "+
            (map.Complete?"Snapshot probe complete. ":"Partial snapshot. ")+"Imported coordinates are not independently verified; no routes or live traffic inferred.";
    }
    private void RenderTwinVisual(TwinFrame? frame)
    {
        if(TwinScene is null||TwinVisualStatus is null)return;
        TwinScene.SetFrame(frame);
        HomeTwin.SetFrame(frame);
        HomeTwinCounts.Text=frame is null?"No retained frame":Count(frame.Snapshot.Applications)+" app entries\n"+Count(frame.Snapshot.Processes)+" processes\n"+Count(frame.Snapshot.Connections)+" TCP rows";
        TwinVisualStatus.Text=frame is null?"No retained frame.":frame.Label+" · "+Count(frame.Snapshot.Processes)+" processes · "+Count(frame.Snapshot.Applications)+" app entries · "+Count(frame.Snapshot.Drives)+" drives.";
    }
    private void RotateTwin(object sender,RoutedPropertyChangedEventArgs<double> e)
    {if(TwinScene is not null)TwinScene.Angle=e.NewValue;}
    private void IncidentSelection(object sender,SelectionChangedEventArgs e)
    {
        if(IncidentFlow is null)return;
        var row=IncidentGrid.SelectedItem as IncidentContextRow;
        IncidentFlow.SetIncident(row);
        IncidentDetail.Text=row is null?"Select an observation to see the evidence workflow.":row.Context+" "+row.Guidance;
    }
    private void SetIncidentMotion(object sender,RoutedEventArgs e)
    {if(IncidentFlow is not null)IncidentFlow.Motion=IncidentMotion.IsChecked==true;}
}
public sealed class PeerCoordinateView:FrameworkElement
{
    private IReadOnlyList<MappedPeer> points=Array.Empty<MappedPeer>();
    public void SetPoints(IReadOnlyList<MappedPeer> values){points=values;InvalidateVisual();}
    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double w=ActualWidth,h=ActualHeight;if(w<40||h<40)return;
        var area=new Rect(18,14,w-36,h-28);
        var border=new Pen(new SolidColorBrush(Color.FromRgb(216,194,182)),1);
        var ink=new SolidColorBrush(Color.FromRgb(112,37,53));
        dc.DrawRoundedRectangle(new SolidColorBrush(Color.FromRgb(250,242,234)),border,area,8,8);
        Point At(double lat,double lon)=>new(area.Left+(lon+180)/360*area.Width,area.Top+(90-lat)/180*area.Height);
        for(int lat=-60;lat<=60;lat+=30)dc.DrawLine(border,At(lat,-180),At(lat,180));
        for(int lon=-150;lon<=150;lon+=30)dc.DrawLine(border,At(-90,lon),At(90,lon));
        foreach(var p in points)
        {
            var at=At(p.Latitude,p.Longitude);double radius=Math.Min(9,3+Math.Sqrt(p.ObservedEndpoints));
            dc.DrawEllipse(ink,new Pen(Brushes.White,1),at,radius,radius);
        }
    }
}
public sealed class DeviceTwinScene:Grid
{
    private readonly AxisAngleRotation3D rotation=new(new Vector3D(0,1,0),25);
    private readonly Model3DGroup scene=new();
    private readonly Model3DGroup device=new();
    public double Angle{get=>rotation.Angle;set=>rotation.Angle=value;}
    public DeviceTwinScene()
    {
        var viewport=new Viewport3D{Camera=new PerspectiveCamera(new Point3D(5,4,8),new Vector3D(-5,-4,-8),new Vector3D(0,1,0),43)};
        scene.Children.Add(new AmbientLight(Color.FromRgb(180,190,202)));
        scene.Children.Add(new DirectionalLight(Colors.White,new Vector3D(-2,-3,-4)));
        device.Transform=new RotateTransform3D(rotation);
        scene.Children.Add(device);
        viewport.Children.Add(new ModelVisual3D{Content=scene});Children.Add(viewport);
    }
    public void SetFrame(TwinFrame? frame)
    {
        device.Children.Clear();
        if(frame is null)return;
        var s=frame.Snapshot;
        // Schematic device: separate layers of actual observed counts, not hardware layout.
        var layers=new[]{(s.Applications.Items.Count,s.Applications.Complete),(s.Processes.Items.Count,s.Processes.Complete),
            (s.Connections.Items.Count,s.Connections.Complete),(s.Drives.Items.Count,s.Drives.Complete)};
        var colors=new[]{Color.FromRgb(112,37,53),Color.FromRgb(158,87,93),Color.FromRgb(181,133,82),Color.FromRgb(232,192,144)};
        for(int i=0;i<layers.Length;i++)
        {
            var (count,complete)=layers[i];
            var width=0.7+1.6*Math.Log10(1+count)/4.01;
            var color=complete?colors[i]:Color.FromRgb(160,165,173);
            device.Children.Add(Box(-width/2,-1.0+i*0.65,-0.75,width,0.42,1.5,color));
        }
    }
    private static GeometryModel3D Box(double x,double y,double z,double w,double h,double d,Color color)
    {
        var mesh=new MeshGeometry3D{Positions=new Point3DCollection{
            new(x,y,z),new(x+w,y,z),new(x+w,y+h,z),new(x,y+h,z),
            new(x,y,z+d),new(x+w,y,z+d),new(x+w,y+h,z+d),new(x,y+h,z+d)},
            TriangleIndices=new Int32Collection{0,2,1,0,3,2,4,5,6,4,6,7,0,1,5,0,5,4,3,7,6,3,6,2,0,4,7,0,7,3,1,2,6,1,6,5}};
        var material=new DiffuseMaterial(new SolidColorBrush(color));
        return new GeometryModel3D(mesh,material){BackMaterial=material};
    }
}
public sealed class IncidentWorkflowView:FrameworkElement
{
    private readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromMilliseconds(100)};
    private IncidentContextRow? incident;private double phase;private bool motion;
    public bool Motion{get=>motion;set{motion=value;RefreshTimer();InvalidateVisual();}}
    public IncidentWorkflowView()
    {
        timer.Tick+=(_,_)=>{phase=(phase+0.04)%1;InvalidateVisual();};
        Loaded+=(_,_)=>RefreshTimer();Unloaded+=(_,_)=>timer.Stop();IsVisibleChanged+=(_,_)=>RefreshTimer();
    }
    public void SetIncident(IncidentContextRow? value){incident=value;phase=0;RefreshTimer();InvalidateVisual();}
    private void RefreshTimer(){if(IsLoaded&&IsVisible&&motion&&incident is not null&&SystemParameters.ClientAreaAnimation)timer.Start();else timer.Stop();}
    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double w=ActualWidth,h=ActualHeight;if(w<100||h<30)return;
        var ink=new SolidColorBrush(Color.FromRgb(112,37,53));
        var pale=new SolidColorBrush(Color.FromRgb(244,230,221));var y=h/2;
        var positions=new[]{w*0.17,w*0.5,w*0.83};
        var line=new Pen(ink,1){DashStyle=DashStyles.Dash};
        dc.DrawLine(line,new Point(positions[0],y),new Point(positions[2],y));
        foreach(double x in positions)dc.DrawEllipse(pale,new Pen(ink,1.5),new Point(x,y),17,17);
        if(incident is not null&&motion&&SystemParameters.ClientAreaAnimation)dc.DrawEllipse(ink,null,new Point(positions[0]+phase*(positions[2]-positions[0]),y),4,4);
    }
}

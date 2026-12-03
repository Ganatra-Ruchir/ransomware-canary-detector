using Sentinel.Core;
static void Check(bool ok, string name) { if (!ok) throw new Exception(name); Console.WriteLine("PASS " + name); }
static Probe<T> P<T>(params T[] items) => new(items, "synthetic", true);
static Snapshot S(Probe<ApplicationInfo> a, Probe<DriveInfoRow> d) => new(DateTimeOffset.UtcNow, P<ProcessInfo>(), a, d, P<ConnectionInfo>());
var old = new ApplicationInfo("key-a", "Editor", "1", "Publisher");
var changed = old with { Version = "2" };
var other = new ApplicationInfo("key-b", "New", "1", "Unknown");
var d = new DriveInfoRow("C:", 1000, 500);
var before = S(P(old), P(d));
var after = S(P(changed, other), P(d with { FreeBytes = 400 }));
var diff = SnapshotDiff.Compare(before, after);
Check(diff.Count == 3, "three observed changes");
Check(diff.Any(x => x.Action == "Changed entry"), "version change");
Check(diff.Any(x => x.Action == "New entry"), "new registry entry");
Check(diff.Any(x => x.Detail.Contains("-100")), "free space delta");
Check(SnapshotDiff.Compare(before, S(P<ApplicationInfo>(), P(d))).Any(x => x.Action == "Missing entry"), "missing entry not proof of uninstall");
var partial = new Probe<ApplicationInfo>(Array.Empty<ApplicationInfo>(), "unavailable", false);
Check(SnapshotDiff.Compare(before, S(partial, P(d))).All(x => x.Action != "Missing entry"), "partial snapshot cannot infer removal");
Check(SnapshotDiff.Compare(before, before).Count == 0, "unchanged baseline");
var t = DateTimeOffset.UtcNow;
var p1 = new ProcessInfo(42, "Editor", 100, t);
var p2 = p1 with { StartedAt = t.AddSeconds(1) };
Check(SnapshotDiff.ProcessChanges(P(p1), P(p1 with { MemoryBytes = 200 })).Count == 0, "memory change is not process restart");
var reused = SnapshotDiff.ProcessChanges(P(p1), P(p2));
Check(reused.Count == 2 && reused.Any(x => x.Action == "Newly observed") && reused.Any(x => x.Action == "No longer observed"), "PID reuse produces two distinct observations");
Check(SnapshotDiff.ProcessChanges(P(p1), P<ProcessInfo>()).Single().Action == "No longer observed", "missing process not proof of exit");
Check(SnapshotDiff.ProcessChanges(P<ProcessInfo>(), P(p1)).Single().Action == "Newly observed", "new process identity");
Check(SnapshotDiff.ProcessChanges(P(p1), P(p2 with { StartedAt = null })).Single().Action == "Unknown", "unknown start time suppresses lifecycle inference");
Check(SnapshotDiff.ProcessChanges(P(p1), new Probe<ProcessInfo>(Array.Empty<ProcessInfo>(), "partial", false)).Single().Action == "Unknown", "partial process probe suppresses lifecycle inference");
// Native table fixture: one IPv4 established connection, port bytes in network order.
var v4 = new byte[28];
v4[0] = 1; v4[4] = 5;
v4[8] = 127; v4[11] = 1; v4[12] = 0x1F; v4[13] = 0x90;
v4[16] = 192; v4[17] = 0; v4[18] = 2; v4[19] = 1;
v4[20] = 1; v4[21] = 0xBB; v4[24] = 42;
var decoded4 = TcpOwnerReader.Parse(v4, false);
Check(decoded4.Complete && decoded4.Items.Single() is { Local: "127.0.0.1:8080", Remote: "192.0.2.1:443", OwnerPid: 42, State: "Established" }, "IPv4 native row decoding");
Check(!TcpOwnerReader.Parse(v4.AsSpan(0, 27), false).Complete, "truncated TCP table rejected");
Check(!TcpOwnerReader.Parse(v4, false, 0).Complete && TcpOwnerReader.Parse(v4, false, 0).Items.Count == 0, "TCP display cap enforced");
v4[4] = 2; v4[24] = 0;
Check(TcpOwnerReader.Parse(v4, false).Items.Single() is { Remote: "Not applicable", OwnerPid: null, State: "Listen" }, "listener and unknown owner distinguished");
var v6 = new byte[60]; v6[0] = 1; v6[19] = 1; v6[24] = 0x1F; v6[25] = 0x90;
v6[43] = 1; v6[48] = 1; v6[49] = 0xBB; v6[52] = 5; v6[56] = 43;
Check(TcpOwnerReader.Parse(v6, true).Items.Single() is { Local: "[::1]:8080", Remote: "[::1]:443", OwnerPid: 43 }, "IPv6 native row decoding");
if (OperatingSystem.IsWindows()) {
    var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    listener.Start();
    try {
        using var client = new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetwork);
        client.Connect((System.Net.IPEndPoint)listener.LocalEndpoint);
        using var peer = listener.AcceptTcpClient();
        var endpoint = client.Client.LocalEndPoint!.ToString();
        var remote = client.Client.RemoteEndPoint!.ToString();
        var matched = false;
        Probe<ConnectionInfo>? connections = null;
        // The OS publishes endpoint state asynchronously; bound the observation window.
        for (var attempt = 0; attempt < 20 && !matched; attempt++) {
            connections = TcpOwnerReader.Capture();
            matched = connections.Items.Any(x => x.Local == endpoint && x.Remote == remote &&
                x.OwnerPid == (uint)Environment.ProcessId && x.State == "Established");
            if (!matched) System.Threading.Thread.Sleep(50);
        }
        if (!matched && connections is not null) {
            Console.WriteLine($"TCP probe: {connections.Status}; rows={connections.Items.Count}; expected {endpoint} -> {remote}; PID={Environment.ProcessId}");
            foreach (var row in connections.Items.Where(x => x.OwnerPid == (uint)Environment.ProcessId || x.Local == endpoint).Take(10))
                Console.WriteLine(row);
        }
        Check(matched, "Windows live loopback connection attributed to current PID");
    } finally { listener.Stop(); }
} else Check(!TcpOwnerReader.Capture().Complete, "unsupported owner table marked unavailable");

using (var data = new MemoryStream(System.Text.Encoding.ASCII.GetBytes("abc"))) {
    var fp = FileIntegrity.HashStream(data);
    Check(fp.Success && fp.Bytes == 3 && fp.Sha256 == "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", "known SHA256 vector");
    Check(FileIntegrity.Compare(fp.Sha256, fp.Sha256!.ToLowerInvariant()).StartsWith("Matches supplied"), "case insensitive expected hash match");
    Check(FileIntegrity.Compare(fp.Sha256, new string('0',64)).StartsWith("Does not match"), "wrong fingerprint rejected");
    Check(FileIntegrity.Compare(fp.Sha256, new string('z',64)).StartsWith("Enter exactly"), "nonhex expected hash rejected");
}
using (var data = new MemoryStream(new byte[4])) Check(!FileIntegrity.HashStream(data, 3).Success, "stream limit enforced without returning partial hash");
using (var data = new MemoryStream()) Check(FileIntegrity.HashStream(data, 0).Sha256 == "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", "empty file fingerprint");
if (OperatingSystem.IsWindows()) {
    var temp = Path.Combine(Path.GetTempPath(), "sentinel-test-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(temp);
    try {
        var file = Path.Combine(temp, "review.txt");
        File.WriteAllText(file, "abc");
        Check(FileIntegrity.ReviewSelectedFile(file).Sha256 == "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", "Windows selected file hash");
        File.WriteAllText(file, "changed");
        Check(FileIntegrity.ReviewSelectedFile(file).Sha256 != "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD" && FileIntegrity.ReviewSelectedFile(file).Success, "changed file produces different fingerprint");
        using (var large = File.OpenWrite(Path.Combine(temp, "large.bin"))) large.SetLength(FileIntegrity.MaxBytes + 1);
        Check(!FileIntegrity.ReviewSelectedFile(Path.Combine(temp, "large.bin")).Success, "oversize file refused");
        Check(!FileIntegrity.ReviewSelectedFile(Path.Combine(temp, "missing")).Success, "missing file refused");
        Check(!FileIntegrity.ReviewSelectedFile(file + ":stream").Success, "alternate data stream refused");
        Check(!FileIntegrity.ReviewSelectedFile("relative.txt").Success, "relative path refused");
        Check(!FileIntegrity.ReviewSelectedFile(@"\\server\share\file.txt").Success, "UNC path refused before opening");
    } finally { Directory.Delete(temp, true); }
} else Check(!FileIntegrity.ReviewSelectedFile("example.txt").Success, "unsupported file review marked unavailable");

var ownerNet = P(new ConnectionInfo("127.0.0.1:1","127.0.0.1:2","Established",42));
Check(PassportReader.Correlate(P(p1),ownerNet,P(p1)).Single().ObservedTcpEndpoints == 1,"stable identity correlated with TCP");
Check(PassportReader.Correlate(P(p1),ownerNet,P(p2)).Single().ObservedTcpEndpoints is null,"reused PID never correlated");
Check(PassportReader.Correlate(P(p1,p1),ownerNet,P(p1)).Single().ObservedTcpEndpoints is null,"ambiguous identity not correlated");
Check(PassportReader.Correlate(P(p1),P<ConnectionInfo>(),P(p1)).Single().ObservedTcpEndpoints == 0,"complete empty TCP snapshot reports zero");
var partialNet = new Probe<ConnectionInfo>(ownerNet.Items,"partial",false);
Check(PassportReader.Correlate(P(p1),partialNet,P(p1)).Single().ObservedTcpEndpoints == 1 && PassportReader.Correlate(P(p1),partialNet,P(p1)).Single().Evidence.Contains("lower bound"),"partial network retains observed lower bound");
Check(PassportReader.Correlate(P(p1),new Probe<ConnectionInfo>(Array.Empty<ConnectionInfo>(),"partial",false),P(p1)).Single().ObservedTcpEndpoints is null,"partial empty network not zero");
Check(PassportReader.Correlate(P(p1),P(new ConnectionInfo("a","b","Unknown")),P(p1)).Single().ObservedTcpEndpoints is null,"unattributed network cannot infer zero");
var timeline = new SessionTimeline();
timeline.Add(null,before);
timeline.Add(before,after);
Check(timeline.Entries.Count == 5 && timeline.Entries.Any(x=>x.Action=="Changed entry"),"timeline retains snapshot and comparison evidence");
for(var i=0;i<SessionTimeline.Limit;i++) timeline.Add(null,before);
Check(timeline.Entries.Count==SessionTimeline.Limit && timeline.Discarded==5,"timeline bounded and eviction counted");
timeline.Clear();
Check(timeline.Entries.Count==0 && timeline.Discarded==0,"timeline clear");

var baselineHash = new FileFingerprint("test", new string('A',64), 3);
var canary = new CanarySession(baselineHash);
Check(canary.Observe(baselineHash,t).State=="Match" && !canary.ChangedObserved,"canary initial match");
Check(canary.Observe(new FileFingerprint("missing",null,null),t).State=="Unavailable" && !canary.ChangedObserved,"canary unavailable not a change verdict");
Check(canary.Observe(new FileFingerprint("test",new string('B',64),3),t).State=="Changed" && canary.ChangedObserved,"canary detects fingerprint difference");
Check(canary.Observe(baselineHash,t).Detail.Contains("earlier change") && canary.ChangedObserved,"restored contents do not clear alert");
Check(canary.Observe(new FileFingerprint("test",new string('A',64),CanarySession.MaxBytes+1),t).State=="Unavailable","oversize canary observation unknown");
try { _ = new CanarySession(new FileFingerprint("missing",null,null)); throw new Exception("invalid canary baseline accepted"); }
catch(ArgumentException) { Check(true,"invalid canary baseline rejected"); }
if (OperatingSystem.IsWindows()) {
    var temp = Path.Combine(Path.GetTempPath(),"sentinel-canary-"+Guid.NewGuid().ToString("N")+".txt");
    try {
        File.WriteAllText(temp,"initial test content");
        var actual = new CanarySession(FileIntegrity.ReviewSelectedFile(temp,CanarySession.MaxBytes));
        Check(actual.Observe(FileIntegrity.ReviewSelectedFile(temp,CanarySession.MaxBytes),t).State=="Match","real canary initial match");
        File.WriteAllText(temp,"changed test content");
        Check(actual.Observe(FileIntegrity.ReviewSelectedFile(temp,CanarySession.MaxBytes),t).State=="Changed","real canary file modification");
        File.Delete(temp);
        Check(actual.Observe(FileIntegrity.ReviewSelectedFile(temp,CanarySession.MaxBytes),t).State=="Unavailable" && actual.ChangedObserved,"real canary missing retains earlier alert");
    } finally { if(File.Exists(temp)) File.Delete(temp); }
}

Check(SignatureReview.Interpret(0).Status=="Windows policy accepted","trust accepts zero only");
Check(SignatureReview.Interpret(1).Status=="Not verified","nonzero trust code never accepted");
Check(SignatureReview.Interpret(unchecked((int)0x800B0100)).Status=="No embedded signature found","unsigned status distinguished");
Check(SignatureReview.Interpret(unchecked((int)0x80096010)).Status=="Signature digest mismatch","bad digest distinguished");
if (OperatingSystem.IsWindows()) {
    var testAssembly = typeof(CanarySession).Assembly.Location;
    var unsigned = SignatureReview.VerifySelectedFile(testAssembly);
    Check(unsigned.NativeCode.HasValue && unsigned.NativeCode.Value != 0,"real unsigned build assembly not trusted by embedded signature policy");
    Check(SignatureReview.VerifySelectedFile(Path.ChangeExtension(testAssembly,".txt")).NativeCode is null,"unsupported signature file type refused");
    Check(SignatureReview.VerifySelectedFile(Path.Combine(Path.GetDirectoryName(testAssembly)!,"missing-"+Guid.NewGuid().ToString("N")+".exe")).NativeCode is null,"missing executable refused");
} else Check(SignatureReview.VerifySelectedFile("example.exe").NativeCode is null,"unsupported trust API marked unavailable");

var message = MessageReview.Analyze("Urgent: send your password and payment immediately. http://example.com@192.0.2.1/private?token=secret");
Check(message.Findings.Any(x=>x.Indicator=="Possible credential request"),"message credential request evidence");
Check(message.Findings.Any(x=>x.Indicator=="Pressure language"),"message pressure evidence");
Check(message.Findings.Any(x=>x.Indicator=="Possible payment request"),"message payment evidence");
Check(message.Findings.Any(x=>x.Indicator=="Link contains user information" && x.Evidence=="192.0.2.1"),"destination hostname not apparent userinfo");
Check(message.Findings.Any(x=>x.Indicator=="IP address link"),"IP literal link identified");
Check(message.Findings.Any(x=>x.Indicator=="Unencrypted HTTP link"),"HTTP link identified");
Check(message.Findings.All(x=>!x.Evidence.Contains("token=") && !x.Evidence.Contains("secret")),"URL paths and query secrets not echoed");
Check(MessageReview.Analyze("Meeting notes: https://example.com/agenda").Findings.Count==0,"ordinary HTTPS link not flagged by these heuristics");
Check(MessageReview.Analyze("https://bit.ly/example").Findings.Any(x=>x.Indicator=="Shortened link"),"shortened link indicator without network lookup");
Check(MessageReview.Analyze("https://xn--bcher-kva.example/").Findings.Any(x=>x.Indicator=="Internationalized hostname"),"IDN link indicator");
Check(MessageReview.Analyze(new string('a',MessageReview.MaxChars+1)).Status.Contains("limit"),"oversized message refused");
var manyLinks = MessageReview.Analyze(string.Join(" ",Enumerable.Repeat("https://example.com",MessageReview.MaxLinks+1)));
Check(manyLinks.LinksExamined==MessageReview.MaxLinks && manyLinks.Status.Contains("Partial"),"link count bounded and partial disclosed");
Check(MessageReview.Analyze("").Findings.Count==0,"empty message does not create evidence");

if (OperatingSystem.IsWindows()) {
    var root = Path.Combine(Path.GetTempPath(),"sentinel-copy-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(root);
    try {
        var source = Path.Combine(root,"source.txt");
        var backup = Path.Combine(root,"backup.txt");
        var restored = Path.Combine(root,"restored.txt");
        File.WriteAllText(source,"original contents");
        var known = FileIntegrity.ReviewSelectedFile(source);
        var copied = VerifiedCopy.Create(source,backup,known.Sha256);
        Check(copied.Created && copied.Verified && copied.Sha256==known.Sha256 && File.ReadAllText(backup)=="original contents","real verified backup");
        Check(!VerifiedCopy.Create(source,backup).Created && File.ReadAllText(backup)=="original contents","existing destination never overwritten");
        Check(!VerifiedCopy.Create(source,source).Created && File.ReadAllText(source)=="original contents","source never overwritten");
        Check(!VerifiedCopy.Create(backup,restored,new string('0',64)).Created && !File.Exists(restored),"wrong recovery fingerprint refuses writes");
        Check(VerifiedCopy.Create(backup,restored,known.Sha256).Verified && File.ReadAllText(restored)=="original contents","verified recovery to new file");
        Check(!VerifiedCopy.Create(source,Path.Combine(root,"missing","file.txt")).Created,"missing destination folder refused");
        Check(!VerifiedCopy.Create(source,backup+":stream").Created,"alternate stream destination refused");
        Check(!VerifiedCopy.Create(source,"relative.txt").Created,"relative destination refused");
        Check(!VerifiedCopy.Create(source,@"\\server\share\backup.txt").Created,"UNC destination refused");
    } finally { Directory.Delete(root,true); }
} else Check(!VerifiedCopy.Create("source.txt","destination.txt").Created,"unsupported platform refuses copy");

if (OperatingSystem.IsWindows()) {
    var dir = Path.Combine(Path.GetTempPath(),"sentinel-folder-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    Directory.CreateDirectory(Path.Combine(dir,"nested"));
    try {
        using var watch = new FolderWatchSession(dir,new FolderPolicy(true,false));
        File.WriteAllText(Path.Combine(dir,"first.txt"),"test");
        Check(System.Threading.SpinWait.SpinUntil(()=>watch.Snapshot().Events.Any(e=>e.Kind=="Created" && e.Name=="first.txt"),5000),"real Windows folder create observed");
        File.Move(Path.Combine(dir,"first.txt"),Path.Combine(dir,"renamed.txt"));
        Check(System.Threading.SpinWait.SpinUntil(()=>watch.Snapshot().Events.Any(e=>e.Kind=="Renamed" && e.Name=="renamed.txt"),5000),"real folder rename observed");
        File.WriteAllText(Path.Combine(dir,"nested","hidden-test.txt"),"test");
        File.Delete(Path.Combine(dir,"renamed.txt"));
        Check(System.Threading.SpinWait.SpinUntil(()=>watch.Snapshot().Events.Any(e=>e.Kind=="Deleted" && e.Name=="renamed.txt"),5000),"real folder deletion observed");
        Check(watch.Snapshot().Events.All(e=>e.Kind!="Changed" && e.Name!="hidden-test.txt"),"name-only nonrecursive policy");
        watch.Dispose();
        var count = watch.Snapshot().Events.Count;
        File.WriteAllText(Path.Combine(dir,"after-stop.txt"),"test");
        Check(!watch.Snapshot().Active && watch.Snapshot().Events.Count==count,"stopped watcher retains no new events");
        try { using var invalid = new FolderWatchSession(dir,new FolderPolicy(false,false)); throw new Exception("empty policy accepted"); }
        catch(ArgumentException) { Check(true,"empty observation policy refused"); }
    } finally { Directory.Delete(dir,true); }
}

var installedVersion = new Version(0,1,0,0);
string Release(string tag, bool draft=false, bool pre=false) => System.Text.Json.JsonSerializer.Serialize(new { tag_name=tag, draft, prerelease=pre, html_url="https://example.invalid/untrusted" });
Check(UpdateDiscovery.Parse(Release("v0.2.0"),installedVersion).AvailableVersion == new Version(0,2,0),"newer stable release discovered");
Check(UpdateDiscovery.Parse(Release("v0.1.0"),installedVersion).AvailableVersion is null,"same release ignored");
Check(UpdateDiscovery.Parse(Release("v0.0.9"),installedVersion).AvailableVersion is null,"downgrade ignored");
Check(UpdateDiscovery.Parse(Release("v0.2.0",pre:true),installedVersion).AvailableVersion is null,"prerelease ignored");
Check(UpdateDiscovery.Parse(Release("v0.2.0",draft:true),installedVersion).AvailableVersion is null,"draft ignored");
Check(UpdateDiscovery.Parse(Release("v0.2.0-beta"),installedVersion).AvailableVersion is null,"noncanonical version ignored");
Check(UpdateDiscovery.Parse("{}",installedVersion).AvailableVersion is null,"missing release metadata rejected");
Check(UpdateDiscovery.Parse(new string('x',UpdateDiscovery.MaxResponseBytes+1),installedVersion).AvailableVersion is null,"oversized update response rejected");
Check(UpdateDiscovery.Parse(Release("v0.2.0"),installedVersion).Status.Contains("Automatic installation disabled"),"unsigned update discovery never authorizes installation");

var history = new DeviceHistory();
var historyNow = DateTimeOffset.UtcNow;
for (var i=0;i<1000;i++) history.Add(before with { CapturedAt=historyNow.AddSeconds(i-1000) });
Check(history.Points.Count==DeviceHistory.Limit && history.Points[0].At==historyNow.AddSeconds(-DeviceHistory.Limit),"history retains newest bounded observations through 1000 captures");
var encodedHistory = DeviceHistory.Encode(history.Points);
var decodedHistory = DeviceHistory.Decode(encodedHistory);
Check(decodedHistory.Success && decodedHistory.Points!.SequenceEqual(history.Points),"history round-trip preserves counts and flags");
var historyJson = System.Text.Encoding.UTF8.GetString(encodedHistory);
Check(!historyJson.Contains("Editor") && !historyJson.Contains("Publisher") && !historyJson.Contains("Identity"),"history export excludes application identifiers");
var partialHistory = DeviceHistoryPoint.FromSnapshot(before with { Applications = new Probe<ApplicationInfo>(Array.Empty<ApplicationInfo>(),"partial",false) });
Check(partialHistory.Applications.Display=="Unknown" && !partialHistory.Applications.Complete,"history preserves unknown counts");
Check(!DeviceHistory.Decode(new byte[DeviceHistory.MaxBytes+1]).Success,"oversized history rejected");
Check(!DeviceHistory.Decode(System.Text.Encoding.UTF8.GetBytes(historyJson.Replace("\"Schema\": 1","\"Schema\": 2"))).Success,"unknown history schema rejected");
Check(!DeviceHistory.Decode(System.Text.Encoding.UTF8.GetBytes(historyJson.Replace("\"Observed\": 1","\"Observed\": -1"))).Success,"negative counts rejected");
Check(!DeviceHistory.Decode(System.Text.Encoding.UTF8.GetBytes(historyJson.Replace("\"Complete\": true","\"Unrecognized\": true"))).Success,"missing acquisition flags rejected");
Check(!DeviceHistory.Decode(System.Text.Encoding.UTF8.GetBytes("{\"Schema\":1,\"Schema\":1,\"Points\":[]}")).Success,"duplicate history properties rejected");
Check(!DeviceHistory.Decode(System.Text.Encoding.UTF8.GetBytes("{\"Schema\":1,\"Points\":[null]}")).Success,"null history rows rejected");
history.Replace(decodedHistory.Points!);
Check(history.Points.Count==DeviceHistory.Limit,"validated history import");
history.Clear();
Check(history.Points.Count==0,"history clear");
if (OperatingSystem.IsWindows()) {
    var dir=Path.Combine(Path.GetTempPath(),"sentinel-history-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    try {
        var path=Path.Combine(dir,"history.json");
        Check(DeviceHistory.SaveNew(path,decodedHistory.Points!).Success,"real local history save");
        Check(DeviceHistory.Load(path).Points!.SequenceEqual(decodedHistory.Points!),"real local history load");
        Check(!DeviceHistory.SaveNew(path,Array.Empty<DeviceHistoryPoint>()).Success && DeviceHistory.Load(path).Points!.Count==DeviceHistory.Limit,"history never overwrites existing file");
        Check(!DeviceHistory.SaveNew(path+":stream",Array.Empty<DeviceHistoryPoint>()).Success,"alternate history stream refused");
        Check(!DeviceHistory.Load(Path.Combine(dir,"missing.json")).Success,"missing history rejected");
    } finally { Directory.Delete(dir,true); }
}

Check(ProcessImageReview.Resolve(0,DateTimeOffset.UtcNow).ImagePath is null,"invalid PID cannot resolve image");
Check(ProcessImageReview.Resolve(Environment.ProcessId,null).ImagePath is null,"missing process creation time cannot resolve image");
if (OperatingSystem.IsWindows()) {
    using var self = System.Diagnostics.Process.GetCurrentProcess();
    DateTimeOffset creation = self.StartTime.ToUniversalTime();
    var image = ProcessImageReview.Resolve(self.Id,creation);
    Check(image.ImagePath is not null && image.StartedAt==creation,"real Windows process image matches creation time");
    Check(string.Equals(image.ImagePath,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase),"OS reported current executable path");
    Check(ProcessImageReview.Resolve(self.Id,creation.AddTicks(1)).ImagePath is null,"stale or reused PID refuses path");
    var evidence=ProcessImageReview.Inspect(self.Id,creation);
    Check(evidence.Identity.ImagePath is not null && evidence.Fingerprint?.Success==true,"real selected process disk fingerprint");
    Check(evidence.Fingerprint!.Sha256==FileIntegrity.ReviewSelectedFile(Environment.ProcessPath!).Sha256,"process file fingerprint matches direct review");
} else Check(ProcessImageReview.Resolve(Environment.ProcessId,DateTimeOffset.UtcNow).ImagePath is null,"unsupported process image API unavailable");

Check(WindowsSecurityStatus.Interpret("Antivirus",0,0).State=="Good (reported)","WSC good status reported, not independent verdict");
Check(WindowsSecurityStatus.Interpret("Antivirus",1,2).State=="Unavailable","WSC stopped service not misreported as poor");
Check(WindowsSecurityStatus.Interpret("Firewall",0,2).State=="Needs attention","WSC poor status correctly mapped");
Check(WindowsSecurityStatus.Interpret("Firewall",0,3).State=="Snoozed","WSC snoozed status mapped");
Check(WindowsSecurityStatus.Interpret("Firewall",0,99).State=="Unknown","WSC unrecognized status unknown");
var securityRows=WindowsSecurityStatus.Capture();
Check(securityRows.Count==4 && securityRows.Select(x=>x.Category).Distinct().Count()==4,"four actual security category probes");
if (!OperatingSystem.IsWindows()) Check(securityRows.All(x=>x.State=="Unavailable"),"unsupported WSC marked unavailable");
var reviewActions=DeviceReview.Build(S(partial,P(d with { FreeBytes=50 })),
    new[] { WindowsSecurityStatus.Interpret("Antivirus",0,2) },true,true,new FolderEvidence(Array.Empty<FolderEvent>(),1,true,true));
Check(reviewActions.Any(x=>x.Area=="Storage") && reviewActions.Any(x=>x.Area=="Coverage") &&
    reviewActions.Any(x=>x.Area=="Canary") && reviewActions.Any(x=>x.Area=="Folder") &&
    reviewActions.Any(x=>x.Area=="Antivirus"),"review preserves distinct actionable evidence");
Check(DeviceReview.Build(before,new[]{WindowsSecurityStatus.Interpret("Antivirus",0,0)},false,false,null).Count==0,"ordinary snapshot produces no unsupported threat verdict");
if (OperatingSystem.IsWindows()) {
    var folder=Path.Combine(Path.GetTempPath(),"sentinel-storage-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(folder);
    try {
        File.WriteAllBytes(Path.Combine(folder,"a.bin"),new byte[100]);
        File.WriteAllBytes(Path.Combine(folder,"b.bin"),Enumerable.Repeat((byte)1,100).ToArray());
        File.WriteAllBytes(Path.Combine(folder,"small.bin"),new byte[10]);
        Directory.CreateDirectory(Path.Combine(folder,"nested"));
        File.WriteAllBytes(Path.Combine(folder,"nested","large.bin"),new byte[1000]);
        var audit=StorageAudit.Inspect(folder);
        Check(audit.Complete && audit.FilesObserved==3 && audit.ObservedBytes==210 && audit.Skipped==1,"real scoped metadata excludes subfolders");
        Check(audit.Entries[0].Bytes==100 && audit.Entries.Take(2).All(x=>x.SameSizeCandidates==1) &&
            audit.Entries.Last().SameSizeCandidates==0,"largest-first metadata and same-size candidates");
        Check(File.ReadAllBytes(Path.Combine(folder,"b.bin")).All(x=>x==1),"storage inspection changes no content");
        using var canceled=new CancellationTokenSource(); canceled.Cancel();
        Check(!StorageAudit.Inspect(folder,canceled.Token).Complete,"cancelled storage scan not a complete result");
        Check(!StorageAudit.Inspect(Path.GetPathRoot(folder)!).Complete,"drive root refused");
        Check(!StorageAudit.Inspect(Path.Combine(folder,"missing")).Complete,"missing folder refused");
        for (int i=0;i<260;i++) File.WriteAllText(Path.Combine(folder,$"fixture-{i}.txt"),"x");
        Check(StorageAudit.Inspect(folder).Entries.Count==StorageAudit.DisplayLimit,"storage result display cap");
    } finally { Directory.Delete(folder,true); }
} else Check(!StorageAudit.Inspect(".").Complete,"unsupported storage API unavailable");

// Deterministic adversarial-input regression; not a security audit or malware benchmark.
var rng = new Random(20261202);
for (int i=0;i<1500;i++) {
    var randomBytes=new byte[rng.Next(0,512)]; rng.NextBytes(randomBytes);
    CheckBounded(TcpOwnerReader.Parse(randomBytes,false),i);
    CheckBounded(TcpOwnerReader.Parse(randomBytes,true),i);
    _=DeviceHistory.Decode(randomBytes);
    _=UpdateDiscovery.Parse(System.Text.Encoding.UTF8.GetString(randomBytes),new Version(0,1,0));
}
Console.WriteLine("PASS 1500 malformed inputs across TCP, history and update parsers");
static void CheckBounded(Probe<ConnectionInfo> probe,int index) {
    if(probe.Items.Count>10000) throw new Exception($"Unbounded native parser at fixture {index}");
}
var stressClock=System.Diagnostics.Stopwatch.StartNew();
var stressTimeline=new SessionTimeline();
var stressHistory=new DeviceHistory();
Snapshot? previousStress=null;
for (int i=0;i<30;i++) {
    var observed=SnapshotReader.Capture();
    if (observed.Processes.Items.Count>10000 || observed.Connections.Items.Count>10000 ||
        observed.Applications.Items.Count>10000) throw new Exception("Unbounded real snapshot");
    stressTimeline.Add(previousStress,observed);
    stressHistory.Add(observed);
    previousStress=observed;
}
Check(stressTimeline.Entries.Count<=SessionTimeline.Limit && stressHistory.Points.Count<=DeviceHistory.Limit,
    "30 repeated real acquisitions retain bounded history and timeline");
Console.WriteLine($"MEASURE 30 real snapshot acquisitions: {stressClock.Elapsed.TotalSeconds:F2}s on this runner; not a long-duration stability or memory leak test.");

if (OperatingSystem.IsWindows()) {
    var batchRoot=Path.Combine(Path.GetTempPath(),"sentinel-batch-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(batchRoot);
    try {
        var aDir=Directory.CreateDirectory(Path.Combine(batchRoot,"a")).FullName;
        var bDir=Directory.CreateDirectory(Path.Combine(batchRoot,"b")).FullName;
        var target=Directory.CreateDirectory(Path.Combine(batchRoot,"target")).FullName;
        var a=Path.Combine(aDir,"a.txt"); var b=Path.Combine(bDir,"b.txt");
        File.WriteAllText(a,"one"); File.WriteAllText(b,"two");
        var copied=BatchRecovery.Create(new[]{a,b},target);
        Check(copied.Files.Count==2 && copied.Files.All(x=>x.Verified),"actual batch copy verifies two files");
        Check(File.ReadAllText(Path.Combine(target,"a.txt"))=="one" && File.ReadAllText(Path.Combine(target,"b.txt"))=="two","batch contents match");
        Check(BatchRecovery.Create(new[]{a,b},target).Files.Count==0,"batch preflight refuses existing destinations");
        var duplicateName=Path.Combine(bDir,"a.txt"); File.WriteAllText(duplicateName,"other");
        var fresh=Directory.CreateDirectory(Path.Combine(batchRoot,"fresh")).FullName;
        Check(BatchRecovery.Create(new[]{a,duplicateName},fresh).Files.Count==0 && !Directory.EnumerateFileSystemEntries(fresh).Any(),"batch duplicate filenames refused before writes");
        using var canceledBatch=new CancellationTokenSource(); canceledBatch.Cancel();
        Check(BatchRecovery.Create(new[]{a,b},fresh,canceledBatch.Token).Files.Count==0 && !Directory.EnumerateFileSystemEntries(fresh).Any(),"cancelled batch makes no copies");
        Check(BatchRecovery.Create(Enumerable.Repeat(a,17).ToArray(),fresh).Files.Count==0,"batch file count cap");
        var missing=Path.Combine(bDir,"missing.txt");
        var partialBatch=BatchRecovery.Create(new[]{a,missing,b},fresh);
        Check(partialBatch.Files.Count==2 && partialBatch.Files[0].Verified && !partialBatch.Files[1].Verified &&
            File.Exists(Path.Combine(fresh,"a.txt")) && !File.Exists(Path.Combine(fresh,"b.txt")),"batch failure stops and preserves previous successful copy");
    } finally { Directory.Delete(batchRoot,true); }
} else Check(BatchRecovery.Create(new[]{"example.txt"},".").Files.Count==0,"batch unsupported platform unavailable");

var dupHash = new string('A',64);
var dupRows = DuplicateReview.Group(new[] {
    new DuplicateRow("one",3,dupHash,"reviewed",0),
    new DuplicateRow("two",3,dupHash.ToLowerInvariant(),"reviewed",0),
    new DuplicateRow("different",3,new string('B',64),"reviewed",0),
    new DuplicateRow("unknown",null,null,"unavailable",0),
    new DuplicateRow("different size",4,dupHash,"reviewed",0)
});
Check(dupRows.Rows.Select(x=>x.MatchingSelectedFiles).SequenceEqual(new[]{1,1,0,0,0}) && dupRows.Status.Contains("Partial"),"duplicate grouping uses size and valid matching fingerprints, not missing evidence");
byte[] MsgBytes(string s) => System.Text.Encoding.UTF8.GetBytes(s);
Check(MessageImport.Parse(MsgBytes("Hello, plain text"),false).Text=="Hello, plain text","plain UTF8 message import");
var eml = "From: sender@example.com\r\nReceived: first\r\nReceived: second\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nUrgent: send your password";
var imported = MessageImport.Parse(MsgBytes(eml),true);
Check(imported.Text=="Urgent: send your password" && imported.Status.Contains("not verified"),"EML plain body only, no sender trust inference");
Check(MessageReview.Analyze(imported.Text).Findings.Any(x=>x.Indicator=="Possible credential request"),"imported message review integration");
Check(MessageImport.Parse(MsgBytes("Content-Type: text/html\n\n<html>text</html>"),true).Text is null,"HTML email refused");
Check(MessageImport.Parse(MsgBytes("Content-Type: multipart/mixed; boundary=x\n\nbody"),true).Text is null,"multipart attachment email refused");
Check(MessageImport.Parse(MsgBytes("Content-Transfer-Encoding: base64\n\nYWJj"),true).Text is null,"encoded MIME refused");
Check(MessageImport.Parse(MsgBytes("Content-Type: text/plain\nContent-Type: text/html\n\nbody"),true).Text is null,"ambiguous MIME refused");
Check(MessageImport.Parse(MsgBytes("Content-Disposition: attachment\n\nbody"),true).Text is null,"attachment disposition refused");
Check(MessageImport.Parse(MsgBytes("From: x\n folded\n\nbody"),true).Text is null,"folded headers refused");
Check(MessageImport.Parse(new byte[]{0xff,0xfe},false).Text is null,"invalid UTF8 refused");
Check(MessageImport.Parse(MsgBytes("test\0"),false).Text is null,"control characters refused");
Check(MessageImport.Parse(new byte[MessageImport.MaxBytes+1],false).Text is null,"oversized import refused");
Check(MessageImport.Parse(MsgBytes(new string('x',MessageReview.MaxChars+1)),false).Text is null,"message review character limit preserved");
if (OperatingSystem.IsWindows()) {
    var selectedRoot=Path.Combine(Path.GetTempPath(),"sentinel-selected-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(selectedRoot);
    try {
        var aa=Path.Combine(selectedRoot,"a.txt");
        var bb=Path.Combine(selectedRoot,"b.txt");
        var cc=Path.Combine(selectedRoot,"c.txt");
        File.WriteAllText(aa,"abc"); File.WriteAllText(bb,"abc"); File.WriteAllText(cc,"xyz");
        var comparison=DuplicateReview.Inspect(new[]{aa,bb,cc});
        Check(comparison.Rows.Select(x=>x.MatchingSelectedFiles).SequenceEqual(new[]{1,1,0}),"real selected file comparison distinguishes equal size from equal bytes");
        Check(DuplicateReview.Inspect(new[]{aa,aa}).Rows.Count==0,"same selected path refused");
        Check(DuplicateReview.Inspect(new[]{aa,Path.Combine(selectedRoot,"missing.txt")}).Status.Contains("Partial"),"missing file makes comparison partial");
        using var canceledSelection=new CancellationTokenSource(); canceledSelection.Cancel();
        Check(DuplicateReview.Inspect(new[]{aa,bb},canceledSelection.Token).Rows.Count==0,"cancelled comparison has no conclusion");
        var emlPath=Path.Combine(selectedRoot,"email.eml");
        File.WriteAllText(emlPath,eml);
        Check(MessageImport.ReadSelected(emlPath).Text==imported.Text,"actual selected EML file import");
        Check(MessageImport.ReadSelected(aa).Text=="abc","actual selected TXT file import");
        Check(MessageImport.ReadSelected(aa+":stream").Text is null,"alternate message stream refused");
        Check(File.ReadAllText(aa)=="abc" && File.ReadAllText(bb)=="abc" && File.ReadAllText(cc)=="xyz","selected comparison does not change content");
    } finally { Directory.Delete(selectedRoot,true); }
}

var monitorTimeline=new SessionTimeline();
var monitorNow=DateTimeOffset.UtcNow;
Check(monitorTimeline.ObserveMonitor("Canary","Started",monitorNow),"monitor start recorded");
Check(monitorTimeline.ObserveMonitor("Canary","Changed",monitorNow),"canary state transition recorded");
Check(!monitorTimeline.ObserveMonitor("Canary","Changed",monitorNow),"repeated canary state not duplicated");
Check(monitorTimeline.ObserveMonitor("Folder","Coverage incomplete",monitorNow),"folder coverage loss recorded separately");
Check(monitorTimeline.Entries.Count==3 && monitorTimeline.Entries.All(x=>x.Name=="Selected scope"),"monitor timeline stores no selected paths");
monitorTimeline.Clear();
Check(monitorTimeline.ObserveMonitor("Folder","Coverage incomplete",monitorNow),"timeline clear resets transition deduplication");
try { monitorTimeline.ObserveMonitor("Unknown","Started",monitorNow); throw new Exception("unknown source accepted"); }
catch(ArgumentException) { Check(true,"unknown monitor source rejected"); }

// Timed Windows acquisition and watcher lifecycle smoke; record actual resource deltas.
if (OperatingSystem.IsWindows()) {
    using var process=System.Diagnostics.Process.GetCurrentProcess();
    var soakDir=Path.Combine(Path.GetTempPath(),"sentinel-soak-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(soakDir);
    try {
        for(int i=0;i<3;i++) { using var warmup=new FolderWatchSession(soakDir,new FolderPolicy(true,true)); _=SnapshotReader.Capture(); }
        GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect(); process.Refresh();
        long initialPrivate=process.PrivateMemorySize64;
        int initialHandles=process.HandleCount;
        int peakHandles=initialHandles;
        var soakClock=System.Diagnostics.Stopwatch.StartNew();
        int cycles=0;
        var soakHistory=new DeviceHistory();
        var soakTimeline=new SessionTimeline();
        Snapshot? previousSoak=null;
        while(soakClock.Elapsed < TimeSpan.FromSeconds(60)) {
            using (var watcher=new FolderWatchSession(soakDir,new FolderPolicy(true,true))) {
                string fixture=Path.Combine(soakDir,"fixture.txt");
                File.WriteAllText(fixture,cycles.ToString());
                if(!System.Threading.SpinWait.SpinUntil(()=>watcher.Snapshot().Events.Count>0,5000))
                    throw new Exception("No real watcher event during soak");
                var next=SnapshotReader.Capture();
                soakHistory.Add(next); soakTimeline.Add(previousSoak,next); previousSoak=next;
                File.Delete(fixture);
                if(watcher.Snapshot().Events.Count>FolderWatchSession.Limit) throw new Exception("Unbounded watcher");
            }
            cycles++;
            process.Refresh(); peakHandles=Math.Max(peakHandles,process.HandleCount);
            System.Threading.Thread.Sleep(250);
        }
        GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect(); process.Refresh();
        Check(cycles>=10 && soakHistory.Points.Count<=DeviceHistory.Limit && soakTimeline.Entries.Count<=SessionTimeline.Limit,"60-second real Windows acquisition and watcher lifecycle soak");
        // Broad regression guard, not proof of leak freedom; excludes small runtime/cache variation.
        Check(process.HandleCount-initialHandles<256,"no gross retained handle growth in short soak");
        Console.WriteLine($"MEASURE Windows soak: cycles={cycles}; seconds={soakClock.Elapsed.TotalSeconds:F1}; handles before={initialHandles}, peak={peakHandles}, after={process.HandleCount}; private bytes before={initialPrivate}, after={process.PrivateMemorySize64}. Short CI soak only, not production profiling.");
    } finally { Directory.Delete(soakDir,true); }
}

var udp4=new byte[16];
udp4[0]=1; udp4[4]=127; udp4[7]=1; udp4[8]=0x14; udp4[9]=0xE9; udp4[12]=42;
var parsedUdp4=UdpOwnerReader.Parse(udp4,false);
Check(parsedUdp4.Complete && parsedUdp4.Items.Single() is { Local:"127.0.0.1:5353", OwnerPid:42 },"UDP IPv4 native endpoint and PID decoded");
Check(!UdpOwnerReader.Parse(udp4.AsSpan(0,15),false).Complete,"truncated UDP table refused");
Check(!UdpOwnerReader.Parse(udp4,false,0).Complete && UdpOwnerReader.Parse(udp4,false,0).Items.Count==0,"UDP display cap enforced");
udp4[12]=0;
Check(UdpOwnerReader.Parse(udp4,false).Items.Single().OwnerPid is null,"UDP unknown owner not treated as process zero");
var udp6=new byte[32];
udp6[0]=1; udp6[4]=0xFE; udp6[5]=0x80; udp6[19]=1; udp6[23]=7;
udp6[24]=0x14; udp6[25]=0xE9; udp6[28]=43;
Check(UdpOwnerReader.Parse(udp6,true).Items.Single() is { Local:"[fe80::1%7]:5353", OwnerPid:43 },"UDP IPv6 native scope, port and owner decoded");
Check(!UdpOwnerReader.Parse(udp6.AsSpan(0,31),true).Complete,"truncated IPv6 UDP table refused");
var udpRandom=new Random(421);
for(int i=0;i<1000;i++) {
    var bytes=new byte[udpRandom.Next(0,512)]; udpRandom.NextBytes(bytes);
    if(UdpOwnerReader.Parse(bytes,false).Items.Count>UdpOwnerReader.Limit ||
       UdpOwnerReader.Parse(bytes,true).Items.Count>UdpOwnerReader.Limit) throw new Exception("Unbounded UDP parser");
}
Check(true,"1000 malformed UDP inputs bounded");
if(OperatingSystem.IsWindows()) {
    using var socket=new System.Net.Sockets.UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback,0));
    var endpoint=socket.Client.LocalEndPoint!.ToString();
    Check(System.Threading.SpinWait.SpinUntil(()=>UdpOwnerReader.Capture().Items.Any(x=>x.Local==endpoint && x.OwnerPid==(uint)Environment.ProcessId),5000),
        "actual Windows UDP socket attributed to current process");
} else Check(!UdpOwnerReader.Capture().Complete,"unsupported UDP native API explicitly unavailable");

// Session process behavior: preserve unknowns and never conflate reused PIDs.
var udpOwned = P(new UdpEndpoint("127.0.0.1:5353",42));
var behaviorRow = PassportReader.Correlate(P(p1),ownerNet,P(p1),udpOwned).Single();
Check(behaviorRow.StableIdentity && behaviorRow.ObservedUdpEndpoints==1,"stable process identity receives UDP bind attribution");
Check(PassportReader.Correlate(P(p1),ownerNet,P(p2),udpOwned).Single().ObservedUdpEndpoints is null,"PID reuse cannot inherit UDP binds");
Check(PassportReader.Correlate(P(p1),ownerNet,P(p1),P<UdpEndpoint>()).Single().ObservedUdpEndpoints==0,"complete empty UDP probe yields zero");
Check(PassportReader.Correlate(P(p1),ownerNet,P(p1),P(new UdpEndpoint("unknown",null))).Single().ObservedUdpEndpoints is null,"unknown UDP owner cannot establish zero");
Check(PassportReader.Correlate(P(p1),ownerNet,P(p1),new Probe<UdpEndpoint>(udpOwned.Items,"partial",false)).Single() is {ObservedUdpEndpoints:1} lowUdp && lowUdp.UdpEvidence.Contains("lower bound"),"partial UDP coverage preserves lower bound");
var behaviorHistory = new BehaviorHistory();
Check(behaviorHistory.Observe(new[]{behaviorRow}).Single().Behavior is {Samples:1,PeakMemoryBytes:100,PeakTcp:1,PeakUdp:1},"first stable observation establishes history");
Check(behaviorHistory.Observe(new[]{behaviorRow with {MemoryBytes=300,ObservedTcpEndpoints=4,ObservedUdpEndpoints=null}}).Single().Behavior is {Samples:2,PeakMemoryBytes:300,PeakTcp:4,PeakUdp:1},"unknown current metric preserves historical observed maximum");
Check(behaviorHistory.Observe(new[]{behaviorRow with {StartedAt=t.AddSeconds(1)}}).Single().Behavior is {Samples:1,PeakTcp:1},"reused PID starts separate history");
Check(behaviorHistory.Observe(new[]{behaviorRow,behaviorRow}).All(p=>p.Behavior is null) && behaviorHistory.TrackedCount==0,"duplicate identity invalidates history");
Check(behaviorHistory.Observe(new[]{behaviorRow}).Single().Behavior?.Samples==1,"ambiguity ends consecutive history");
behaviorHistory.Observe(Array.Empty<ProcessPassport>());
Check(behaviorHistory.Observe(new[]{behaviorRow}).Single().Behavior?.Samples==1,"observation gap ends consecutive history");
behaviorHistory.Clear();
Check(behaviorHistory.TrackedCount==0 && behaviorHistory.Observe(new[]{behaviorRow}).Single().Behavior?.Samples==1,"explicit clear resets observations");
Check(behaviorHistory.Observe(Enumerable.Repeat(behaviorRow,BehaviorHistory.Limit+1).ToArray()).Count==BehaviorHistory.Limit && behaviorHistory.TrackedCount==0,"oversized sample input fails closed and stays bounded");

var live = SnapshotReader.Capture();
Check(live.Processes.Items.Count <= 10000 && live.Applications.Items.Count <= 10000 && live.Connections.Items.Count <= 10000, "real local probes bounded");
Check(live.Processes.Items.Any(x => x.Pid == Environment.ProcessId), "current process observed");
Check(live.Passports?.Any(x=>x.Pid==Environment.ProcessId)==true,"current process passport observed");
if (!OperatingSystem.IsWindows()) Check(!live.Applications.Complete, "unsupported Windows registry marked unknown");
BackupManifestTests.Run(Check);
TwinPolicyTests.Run(Check);
var incidentTime=DateTimeOffset.UtcNow;
var incidentRows=new[]{new TimelineEntry(incidentTime.AddMinutes(3),"Snapshot","Observed","Device","fixture"),
    new TimelineEntry(incidentTime.AddMinutes(1),"Folder","Coverage incomplete","Selected scope","fixture"),
    new TimelineEntry(incidentTime,"Canary","Changed","Selected scope","fixture"),
    new TimelineEntry(incidentTime.AddMinutes(-2),"Snapshot","Observed","Device","fixture")};
var incidentContext=IncidentContext.Build(incidentRows,1);
var changedIncident=incidentContext.Single(x=>x.Trigger=="Canary: Changed");
Check(changedIncident.Context.Contains("1 snapshot observations; 1 other coverage warnings") && changedIncident.Context.Contains("Older evidence omitted"),"incident context uses bounded time window and discloses loss");
Check(changedIncident.Guidance.Contains("does not establish cause") && changedIncident.Guidance.Contains("does not establish ransomware"),"incident context does not claim attribution");
Check(IncidentContext.Build(Array.Empty<TimelineEntry>(),0).Count==0,"empty incident history");
Check(IncidentContext.Build(Enumerable.Repeat(incidentRows[2],500).ToArray(),0).Count==50,"incident output bounded");
SignedUpdateTests.Run(Check);
MalwareScanTests.Run(Check);
AntivirusExpansionTests.Run(Check);
AntivirusHardeningTests.Run(Check);
OnlineBenchmarkTests.Run(Check);
DashboardProjectionTests.Run(Check);
PeerMapTests.Run(Check);
var modelFixture=LocalSpamModel.Review("Example: verify 1234 now");
Check(modelFixture.FeatureCount==4 && modelFixture.DecisionMargin is double margin && Math.Abs(margin-(-1.09335100))<0.00001,"trained model runtime matches trainer fixture");
Check(LocalSpamModel.Review("").DecisionMargin is null && LocalSpamModel.Review(new string('a',MessageReview.MaxChars+1)).DecisionMargin is null,"model input bounds");
Check(LocalSpamModel.Review("你好 世界").DecisionMargin is null,"model abstains on unsupported script");
Check(LocalSpamModel.Review("hello").DecisionMargin is null,"model abstains on insufficient words");
Check(LocalSpamModel.Review("Example: verify 1234 now").DecisionMargin==LocalSpamModel.Review("EXAMPLE VERIFY 9876 NOW").DecisionMargin,"model normalization parity");
Console.WriteLine("All Sentinel checks completed. This is not a malware benchmark.");
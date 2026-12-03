using System.Text;
using Sentinel.Core;

internal static class BackupManifestTests
{
    public static void Run(Action<bool,string> check)
    {
        var hash = new string('A',64);
        var batch = new BatchCopyResult("complete",new[]{new BatchCopyRow("example.txt","verified",true,true,hash)});
        var doc = BackupManifest.FromCompleteBatch(batch,1).Manifest!;
        check(doc is not null && BackupManifest.Decode(BackupManifest.Encode(doc)).Manifest?.Files.Single().Sha256 == hash,"backup reference round trip");
        check(BackupManifest.FromCompleteBatch(batch,2).Manifest is null,"partial batch cannot create reference");
        check(BackupManifest.FromCompleteBatch(new BatchCopyResult("failed",new[]{new BatchCopyRow("example.txt","failed",true,false,hash)}),1).Manifest is null,"unverified batch refused");
        var json = Encoding.UTF8.GetString(BackupManifest.Encode(doc!));
        foreach (var invalid in new[]{"../file.txt","CON.txt","name. ","C:secret","file/child"})
            check(BackupManifest.Decode(Encoding.UTF8.GetBytes(json.Replace("example.txt",invalid))).Manifest is null,"reject unsupported reference name "+invalid);
        check(BackupManifest.Decode(Encoding.UTF8.GetBytes(json.Replace("\"Schema\": 1","\"Schema\": 1, \"Schema\": 1"))).Manifest is null,"duplicate schema field refused");
        check(BackupManifest.Decode(new byte[BackupManifest.MaxBytes+1]).Manifest is null,"reference byte limit");
        check(BackupManifest.Verify(doc!,new[]{"example.txt","EXAMPLE.txt"}).Files.Count == 0,"duplicate selected filenames refused");
        if (!OperatingSystem.IsWindows()) return;
        var dir = Path.Combine(Path.GetTempPath(),"sentinel-manifest-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try {
            var file = Path.Combine(dir,"example.txt");
            File.WriteAllText(file,"backup contents");
            var fp = FileIntegrity.ReviewSelectedFile(file);
            var actual = doc! with { Files = new[]{new BackupFingerprint("example.txt",fp.Sha256!)} };
            var manifest = Path.Combine(dir,"reference.json");
            check(BackupManifest.SaveNew(manifest,actual).Manifest is not null,"Windows manifest saved to new path");
            check(BackupManifest.SaveNew(manifest,actual).Manifest is null,"manifest cannot overwrite");
            var loaded = BackupManifest.Load(manifest).Manifest!;
            check(BackupManifest.Verify(loaded,new[]{file}).Files.Single().Match,"actual selected backup matches");
            File.WriteAllText(file,"changed");
            check(!BackupManifest.Verify(loaded,new[]{file}).Files.Single().Match,"changed backup fails verification");
            var unrelated = Path.Combine(dir,"different.txt");
            check(BackupManifest.Verify(loaded,new[]{unrelated}).Files.All(f=>!f.Match),"unselected reference file remains unchecked");
        } finally { Directory.Delete(dir,true); }
    }
}

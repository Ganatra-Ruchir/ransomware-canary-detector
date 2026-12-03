using System.Security.Cryptography;
using System.Text.Json;
using Sentinel.Core;
internal static class AntivirusHardeningTests
{
    public static void Run(Action<bool,string> check)
    {
        const string password="test-only-long-passphrase";
        var source="benign fixture"u8.ToArray();
        var sealedBytes=EncryptedRecovery.Seal(source,password);
        check(EncryptedRecovery.Open(sealedBytes,password)?.SequenceEqual(source)==true,"encrypted recovery roundtrip");
        check(!EncryptedRecovery.Seal(source,password).SequenceEqual(sealedBytes),"random salt and nonce");
        check(EncryptedRecovery.Open(sealedBytes,"incorrect-password") is null,"wrong password refused");
        sealedBytes[^1]^=1;
        check(EncryptedRecovery.Open(sealedBytes,password) is null,"tampering refused");
        check(EncryptedRecovery.Open(sealedBytes[..20],password) is null,"truncated vault refused");
        var now=DateTimeOffset.UtcNow;
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] Pack(int v)
        {
            var payload=JsonSerializer.SerializeToUtf8Bytes(new{schema=1,product="SentinelPC-HashPack",version=v,expires=now.AddDays(1),hashes=new[]{new string('A',64)}});
            return JsonSerializer.SerializeToUtf8Bytes(new{payload,signature=key.SignData(payload,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)});
        }
        var pub=key.ExportSubjectPublicKeyInfo();
        var initial=MalwareHashPack.Verify(Pack(1),pub,now)!;
        var feed=new LocalHashFeed(pub,initial);
        check(feed.Refresh(Pack(2),now)&&feed.Active.Version==2,"signed feed advances");
        check(!feed.Refresh(Pack(1),now)&&feed.Active.Version==2,"feed rollback refused");
        check(!feed.Refresh(new byte[]{1,2,3},now)&&feed.Active.Version==2,"malformed feed preserves active pack");
        var examples=new List<FeatureExample>();
        for(int i=0;i<200;i++)examples.Add(new("fixture-"+i,i%2==0,i%2==0?new[]{0.9,0.05,0.01,0.5}:new[]{0.1,0.1,0.8,0.1}));
        var model=ExperimentalFileModel.Train(examples);
        check(model is not null&&model.Evidence.Test>0&&model.Evidence.Train+model.Evidence.Test==200,"grouped training and holdout counts");
        check(model is not null&&model.Score(new[]{0.9,0.05,0.01,0.5})>model.Score(new[]{0.1,0.1,0.8,0.1}),"synthetic model separation only");
        check(ExperimentalFileModel.Train(examples.Take(10).ToArray()) is null,"small dataset refused");
        check(ExperimentalFileModel.TrainCsv("invalid") is null,"invalid feature CSV refused");
        check(ExperimentalFileModel.Features(source).All(x=>x>=0&&x<=1),"feature normalization");
        if(!OperatingSystem.IsWindows())return;
        var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"sentinel-vault-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var input=Path.Combine(root,"source.txt");var vault=Path.Combine(root,"copy.sentinel-vault");var restore=Path.Combine(root,"copy.sentinel-restored");
            File.WriteAllBytes(input,source);var hash=Convert.ToHexString(SHA256.HashData(source));
            check(EncryptedRecovery.Transfer(input,vault,password,hash,false).StartsWith("Encrypted recovery copy verified")&&File.ReadAllBytes(input).SequenceEqual(source),"real vault copy retains original");
            check(!EncryptedRecovery.Transfer(input,vault,password,hash,false).StartsWith("Encrypted recovery copy verified"),"vault never overwrites");
            check(EncryptedRecovery.Transfer(vault,restore,password,hash,true).StartsWith("Authenticated bytes restored")&&File.ReadAllBytes(restore).SequenceEqual(source),"real vault restore to new name");
            check(!EncryptedRecovery.Transfer(vault,restore,password,hash,true).StartsWith("Authenticated bytes restored"),"restore never overwrites");
            var refused=EncryptedRecovery.CopyAndIsolate(input,vault,password,hash);
            check(!refused.CopyVerified&&!refused.Renamed&&File.Exists(input),"failed copy prevents rename");
            var vault2=Path.Combine(root,"second.sentinel-vault");
            var combined=EncryptedRecovery.CopyAndIsolate(input,vault2,password,hash);
            check(combined.CopyVerified&&combined.Renamed&&File.Exists(vault2)&&!File.Exists(input)&&File.Exists(input+FileIsolation.Suffix),"verified encrypted copy before reversible rename");
            check(FileIsolation.Change(input+FileIsolation.Suffix,hash,true).Changed&&File.ReadAllBytes(input).SequenceEqual(source),"combined isolation reversible");
        }
        finally{Directory.Delete(root,true);}
    }
}

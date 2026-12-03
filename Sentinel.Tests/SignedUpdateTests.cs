using System.Security.Cryptography;
using System.Text.Json;
using Sentinel.Core;
internal static class SignedUpdateTests
{
    public static void Run(Action<bool,string> check)
    {
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub=key.ExportSubjectPublicKeyInfo();
        var bytes=new byte[]{1,2,3,4};
        var installed=new Version(1,0,0);
        byte[] Manifest(string version="1.1.0",long size=4)=>JsonSerializer.SerializeToUtf8Bytes(new {schema=1,product="SentinelPC-Windows-x64",version,bytes=size,sha256=Convert.ToHexString(SHA256.HashData(bytes))});
        byte[] Sign(byte[] m)=>key.SignData(m,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var m=Manifest(); var sig=Sign(m);
        var verified=SignedUpdate.Verify(m,sig,pub,installed);
        check(verified is not null && verified.Version==new Version(1,1,0),"signed manifest verified against explicit trust key");
        check(SignedUpdate.Verify(m,sig,other.ExportSubjectPublicKeyInfo(),installed) is null,"wrong publisher rejected");
        check(SignedUpdate.Verify(Manifest("1.2.0"),sig,pub,installed) is null,"tampered manifest rejected");
        foreach(var invalid in new[]{Manifest("1.0.0"),Manifest("0.9.0"),Manifest("1.1.0",SignedUpdate.PackageLimit+1),System.Text.Encoding.UTF8.GetBytes("{\"schema\":1,\"schema\":1}")})
            check(SignedUpdate.Verify(invalid,Sign(invalid),pub,installed) is null,"signed invalid manifest rejected");
        check(SignedUpdate.Verify(m,sig,Array.Empty<byte>(),installed) is null,"missing trust key fails closed");
        check(verified is not null && SignedUpdate.MatchesPackageAsync(verified,new MemoryStream(bytes)).GetAwaiter().GetResult(),"exact package matches");
        if(verified is null) return;
        foreach(var invalid in new[]{new byte[]{1,2,3,5},new byte[]{1,2,3},new byte[]{1,2,3,4,5}})
            check(!SignedUpdate.MatchesPackageAsync(verified,new MemoryStream(invalid)).GetAwaiter().GetResult(),"changed or wrong length package rejected");
        var recovery=Manifest("1.0.0");
        check(SignedUpdate.VerifyRollbackReference(recovery,Sign(recovery),pub,installed)?.Version==installed,"exact installed recovery version authenticated");
        foreach(var invalid in new[]{Manifest("0.9.0"),Manifest("1.1.0")})
            check(SignedUpdate.VerifyRollbackReference(invalid,Sign(invalid),pub,installed) is null,"wrong recovery version refused");
        UpdatePreparationResult Prepare(byte[] prior,byte[] priorBytes,byte[] nextBytes,CancellationToken token=default) =>
            UpdatePreparation.CheckAsync(m,sig,new MemoryStream(nextBytes),prior,Sign(prior),
                new MemoryStream(priorBytes),pub,installed,token).GetAwaiter().GetResult();
        var prepared=Prepare(recovery,bytes,bytes);
        check(prepared.BothMatched && prepared.Candidate==new Version(1,1,0) && prepared.Recovery==installed,"candidate and exact recovery both match before planning");
        check(!Prepare(Manifest("0.9.0"),bytes,bytes).BothMatched,"arbitrary downgrade is not recovery");
        check(!Prepare(recovery,new byte[]{1,2,3,5},bytes).BothMatched,"tampered recovery package blocks preflight");
        check(!Prepare(recovery,bytes,new byte[]{1,2,3,5}).BothMatched,"tampered update blocks preflight");
        check(!Prepare(recovery,bytes,bytes,new CancellationToken(true)).BothMatched,"cancelled preparation returns no authorization");
    }
}

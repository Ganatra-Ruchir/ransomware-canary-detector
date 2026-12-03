namespace Sentinel.Core;

public sealed record UpdatePreparationResult(string Status,Version? Candidate,Version? Recovery)
{
    public bool BothMatched => Candidate is not null && Recovery is not null;
}

// Preflight only. No execution, download, persistence, or automatic rollback.
// Callers must reverify on the final held file handles before any future installation.
public static class UpdatePreparation
{
    public static async Task<UpdatePreparationResult> CheckAsync(
        byte[] candidateManifest,byte[] candidateSignature,Stream candidatePackage,
        byte[] recoveryManifest,byte[] recoverySignature,Stream recoveryPackage,
        byte[] publisherKey,Version installed,CancellationToken token=default)
    {
        static UpdatePreparationResult Fail(string status)=>new(status,null,null);
        if(token.IsCancellationRequested) return Fail("Cancelled");
        var candidate=SignedUpdate.Verify(candidateManifest,candidateSignature,publisherKey,installed);
        if(candidate is null) return Fail("Candidate manifest rejected");
        var recovery=SignedUpdate.VerifyRollbackReference(recoveryManifest,recoverySignature,publisherKey,installed);
        if(recovery is null) return Fail("Exact installed-version recovery reference required");
        if(!await SignedUpdate.MatchesPackageAsync(candidate,candidatePackage,token))
            return Fail("Candidate package did not match signed reference or check cancelled");
        if(!await SignedUpdate.MatchesPackageAsync(recovery,recoveryPackage,token))
            return Fail("Recovery package did not match signed reference or check cancelled");
        if(token.IsCancellationRequested) return Fail("Cancelled");
        return new("Both package streams matched signed references. Authenticode, live trust, final recheck and approved installation remain required.",candidate.Version,recovery.Version);
    }
}

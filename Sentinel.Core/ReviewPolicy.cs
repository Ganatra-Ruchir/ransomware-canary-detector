namespace Sentinel.Core;

// Changes Sentinel's own review settings only. Never modifies Windows or enables monitoring.
public sealed record ReviewPolicy(int SnapshotSeconds, int LowStoragePercent)
{
    public static ReviewPolicy Default { get; } = new(60,10);
    public bool Valid => SnapshotSeconds is 60 or 120 or 300 && LowStoragePercent is 5 or 10 or 15 or 20;
}
public sealed class ReviewPolicySession
{
    public ReviewPolicy Current { get; private set; } = ReviewPolicy.Default;
    private ReviewPolicy? previous;
    public bool CanUndo => previous is not null;
    public bool Apply(ReviewPolicy next)
    {
        if (!next.Valid || next==Current) return false;
        previous=Current; Current=next; return true;
    }
    public bool Undo()
    {
        if (previous is not ReviewPolicy restore) return false;
        Current=restore; previous=null; return true;
    }
}

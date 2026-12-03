using System.Windows;
using Sentinel.Core;
namespace Sentinel.Desktop;
public partial class MainWindow
{
    private Uri? onlineFeedUri;
    private CancellationTokenSource? onlineConsent;
    private async void StartOnlineFeed(object sender,RoutedEventArgs e)
    {
        if(malwareBusy||feedReading)return;
        var uri=OnlineHashFeed.Validate(MalwareFeedUrl.Text.Trim());
        if(uri is null){MalwareFeedStatus.Text="Enter a raw.githubusercontent.com HTTPS JSON URL without query or credentials.";return;}
        var key=new Microsoft.Win32.OpenFileDialog{Title="Choose independently verified DER public key",Filter="DER|*.der"};
        if(key.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,$"Contact this GitHub raw URL immediately and every 15 minutes while open and idle?\n{uri}\nOnly the pack is requested. GitHub receives ordinary connection metadata, no scan files. Verify the publisher key independently.","Confirm online signature feed",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        StopFeedCore();
        var previous=malwarePack;
        var consent=new CancellationTokenSource();
        onlineConsent=consent;
        SetMalwareBusy(true);
        try
        {
            var pub=await Task.Run(()=>MalwareScope.ReadSmallFile(key.FileName,1024));
            if(pub is null){if(!windowClosed)MalwareFeedStatus.Text="Public key unreadable.";return;}
            var bytes=await OnlineHashFeed.FetchAsync(uri,consent.Token);
            if(windowClosed||consent.IsCancellationRequested)return;
            var candidate=bytes is null?null:MalwareHashPack.Verify(bytes,pub,DateTimeOffset.UtcNow,previous?.Version??0);
            if(candidate is null||(previous is not null&&candidate.KeyId!=previous.KeyId))
            {MalwareFeedStatus.Text="Online pack unavailable or rejected; previous pack retained.";return;}
            localFeed=new LocalHashFeed(pub,candidate);onlineFeedUri=uri;malwarePack=candidate;feedGeneration++;
            MalwarePackStatus.Text=$"Signature verified · v{candidate.Version} · {candidate.Count} hashes.";
            MalwareFeedStatus.Text="Online refresh enabled every 15 minutes while idle.";
            feedTimer.Interval=TimeSpan.FromMinutes(15);feedTimer.Start();
        }
        catch(Exception){if(!windowClosed)MalwareFeedStatus.Text="Online feed failed; previous pack retained.";}
        finally
        {
            if(onlineFeedUri is null&&ReferenceEquals(onlineConsent,consent)){onlineConsent=null;consent.Dispose();}
            if(!windowClosed)SetMalwareBusy(false);
        }
    }

    private async void EvaluateExternalFileModel(object sender,RoutedEventArgs e)
    {
        if(malwareBusy||fileModel is null)return;
        var dialog=new Microsoft.Win32.OpenFileDialog{Title="Select separate labeled evaluation CSV",Filter="CSV|*.csv"};
        if(dialog.ShowDialog(this)!=true)return;
        var frozen=fileModel;
        SetMalwareBusy(true);
        try
        {
            var result=await Task.Run(()=>{
                var bytes=MalwareScope.ReadSmallFile(dialog.FileName,500000);
                return bytes is null?null:frozen.EvaluateExternalCsv(new System.Text.UTF8Encoding(false,true).GetString(bytes));
            });
            if(windowClosed)return;
            MalwareExternalStatus.Text=result is null?"External evaluation refused: overlapping groups, invalid or insufficient labels.":
                $"External user-supplied holdout · n={result.Test} · TP {result.TP}, TN {result.TN}, FP {result.FP}, FN {result.FN}. No tuning performed. Label provenance unverified.";
        }
        catch(Exception){if(!windowClosed)MalwareExternalStatus.Text="Evaluation failed.";}
        finally{if(!windowClosed)SetMalwareBusy(false);}
    }
}

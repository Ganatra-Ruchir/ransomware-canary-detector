using System.Windows;
using Sentinel.Core;

namespace Sentinel.Desktop;
public partial class MainWindow
{
    private readonly System.Windows.Threading.DispatcherTimer feedTimer = new() { Interval=TimeSpan.FromMinutes(1) };
    private LocalHashFeed? localFeed;
    private string? feedPath;
    private bool feedReading;
    private int feedGeneration;
    private ExperimentalFileModel? fileModel;

    private async void StartLocalFeed(object sender,RoutedEventArgs e)
    {
        if(malwareBusy || feedReading) return;
        var pack=new Microsoft.Win32.OpenFileDialog{Title="Choose local signed pack file to refresh",Filter="JSON|*.json"};
        if(pack.ShowDialog(this)!=true)return;
        var key=new Microsoft.Win32.OpenFileDialog{Title="Choose independently trusted DER public key",Filter="DER|*.der"};
        if(key.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,"Re-read this same local signed pack once per minute while open? Trust the selected key only if independently verified. No internet requests. Stop resets the feed session.", "Confirm local update source",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        StopFeedCore();
        var previous=malwarePack;
        SetMalwareBusy(true);
        try
        {
            var result=await Task.Run(()=>{
                var bytes=MalwareScope.ReadSmallFile(pack.FileName,MalwareHashPack.MaxBytes);
                var pub=MalwareScope.ReadSmallFile(key.FileName,1024);
                if(bytes is null||pub is null)return null;
                var candidate=MalwareHashPack.Verify(bytes,pub,DateTimeOffset.UtcNow,previous?.Version??0);
                if(candidate is null||(previous is not null&&candidate.KeyId!=previous.KeyId))return null;
                return new LocalHashFeed(pub,candidate);
            });
            if(windowClosed)return;
            if(result is null){MalwareFeedStatus.Text="Feed rejected. Existing pack retained.";return;}
            localFeed=result;feedPath=pack.FileName;malwarePack=result.Active;feedGeneration++;
            MalwareFeedStatus.Text=$"Automatic local refresh enabled · v{result.Active.Version} · every minute while open.";
            MalwarePackStatus.Text=$"Signature verified · v{result.Active.Version} · {result.Active.Count} hashes.";
            feedTimer.Interval=TimeSpan.FromMinutes(1);feedTimer.Start();
        }
        catch(Exception){if(!windowClosed)MalwareFeedStatus.Text="Cannot start local feed.";}
        finally{if(!windowClosed)SetMalwareBusy(false);}
    }
    private async void PollLocalFeed(object? sender,EventArgs e)
    {
        var current=localFeed;var path=feedPath;var uri=onlineFeedUri;var token=onlineConsent?.Token??CancellationToken.None;int generation=feedGeneration;
        if(current is null||(path is null&&uri is null)||feedReading||malwareBusy)return;
        feedReading=true;
        try
        {
            var bytes=uri is not null?await OnlineHashFeed.FetchAsync(uri,token):await Task.Run(()=>MalwareScope.ReadSmallFile(path!,MalwareHashPack.MaxBytes));
            if(windowClosed||generation!=feedGeneration||malwareBusy)return;
            if(bytes is not null&&current.Refresh(bytes,DateTimeOffset.UtcNow))
            {
                malwarePack=current.Active;
                MalwarePackStatus.Text=$"Signature verified · v{current.Active.Version} · {current.Active.Count} hashes.";
                MalwareFeedStatus.Text=$"Updated to v{current.Active.Version}; applies to next scan.";
            }
            else MalwareFeedStatus.Text=$"No verified newer pack · active v{current.Active.Version}"+(current.Active.Expires<=DateTimeOffset.UtcNow?" expired.":" retained.");
        }
        catch(Exception){if(!windowClosed&&generation==feedGeneration)MalwareFeedStatus.Text="Feed read failed; active pack retained.";}
        finally{feedReading=false;}
    }
    private void StopLocalFeed(object sender,RoutedEventArgs e)=>StopFeedCore();
    private void StopFeedCore()
    {
        feedTimer.Stop();feedGeneration++;localFeed=null;feedPath=null;onlineFeedUri=null;
        onlineConsent?.Cancel();onlineConsent?.Dispose();onlineConsent=null;
        if(!windowClosed)MalwareFeedStatus.Text="Off. Last verified pack retained.";
    }
    private async void TrainFileModel(object sender,RoutedEventArgs e)
    {
        if(malwareBusy)return;
        var dialog=new Microsoft.Win32.OpenFileDialog{Title="Choose labeled feature CSV",Filter="CSV|*.csv"};
        if(dialog.ShowDialog(this)!=true)return;
        SetMalwareBusy(true);
        try
        {
            var trained=await Task.Run(()=>{
                var bytes=MalwareScope.ReadSmallFile(dialog.FileName,500000);
                return bytes is null?null:ExperimentalFileModel.TrainCsv(new System.Text.UTF8Encoding(false,true).GetString(bytes));
            });
            if(windowClosed)return;
            if(trained is null){MalwareModelStatus.Text="Training refused: invalid features or insufficient grouped holdout.";return;}
            fileModel=trained;MalwareExternalStatus.Text="No external evaluation performed.";var m=trained.Evidence;
            MalwareModelStatus.Text=$"Experimental session model · train {m.Train} · holdout {m.Test} · TP {m.TP}, TN {m.TN}, FP {m.FP}, FN {m.FN}. User labels unverified; not independent validation.";
        }
        catch(Exception){if(!windowClosed)MalwareModelStatus.Text="Training failed.";}
        finally{if(!windowClosed)SetMalwareBusy(false);}
    }
    private void ClearFileModel(object sender,RoutedEventArgs e)
    { if(!malwareBusy){fileModel=null;MalwareModelStatus.Text="No model loaded.";MalwareExternalStatus.Text="No external evaluation performed.";MalwareModelEvaluate.IsEnabled=false; } }
    private void OpenSystemProtection(object sender,RoutedEventArgs e)
    {
        if(MessageBox.Show(this,"Open the installed Windows Security settings? Sentinel does not enable, disable or replace your antivirus.","Windows protection",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:windowsdefender"){UseShellExecute=true});}
        catch(Exception){MalwareVaultStatus.Text="Windows Security settings unavailable.";}
    }
    private async void SaveVaultCopy(object sender,RoutedEventArgs e) => await SaveVaultSelection(false);
    private async void SaveVaultAndIsolate(object sender,RoutedEventArgs e) => await SaveVaultSelection(true);
    private async Task SaveVaultSelection(bool isolate)
    {
        if(malwareBusy||MalwareGrid.SelectedItem is not MalwareScanRow row||
            row.Status is not ("Provider detection" or "Signed hash match" or "Supplied deny-list match")||
            !malwarePaths.TryGetValue(row,out var source))return;
        var dialog=new Microsoft.Win32.SaveFileDialog{Title="Save encrypted recovery copy",Filter="Sentinel vault|*.sentinel-vault",DefaultExt=".sentinel-vault",FileName=System.IO.Path.GetFileName(source)+".sentinel-vault"};
        if(dialog.ShowDialog(this)!=true)return;
        var warning=isolate?"Create a verified encrypted copy, then rename the original in place only if its fingerprint still matches? No deletion. The renamed file remains accessible; this is not hardened quarantine.":"Save an encrypted copy only? The original file remains unchanged and may still be dangerous.";
        if(MessageBox.Show(this,warning+" Keep the original SHA-256 and passphrase separately.","Confirm vault operation",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        if(!isolate){await TransferVault(source,dialog.FileName,row.Fingerprint,false);return;}
        var password=MalwareVaultPassword.Password;
        MalwareVaultPassword.Clear();
        SetMalwareBusy(true);
        try
        {
            var result=await Task.Run(()=>EncryptedRecovery.CopyAndIsolate(source,dialog.FileName,password,row.Fingerprint));
            if(windowClosed)return;
            MalwareVaultStatus.Text=result.Status;
            if(result.CopyVerified)MalwareRestoreHash.Text=row.Fingerprint;
            if(result.Renamed){malwarePaths.Remove(row);MalwareGrid.SelectedItem=null;}
        }
        catch(Exception){if(!windowClosed)MalwareVaultStatus.Text="Operation interrupted; inspect the source and encrypted copy before retrying.";}
        finally{if(!windowClosed)SetMalwareBusy(false);}
    }
    private async void RestoreVaultCopy(object sender,RoutedEventArgs e)
    {
        if(malwareBusy)return;
        var hash=MalwareRestoreHash.Text.Trim();
        var source=new Microsoft.Win32.OpenFileDialog{Title="Choose vault container",Filter="Sentinel vault|*.sentinel-vault"};
        if(source.ShowDialog(this)!=true)return;
        var dest=new Microsoft.Win32.SaveFileDialog{Title="Restore to a new non-executable name",Filter="Restored file|*.sentinel-restored",DefaultExt=".sentinel-restored"};
        if(dest.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,"Restore suspected bytes to a new file? Do not open or execute them. The encrypted original remains unchanged.","Confirm vault restore",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        await TransferVault(source.FileName,dest.FileName,hash,true);
    }
    private async Task TransferVault(string source,string destination,string hash,bool restore)
    {
        var password=MalwareVaultPassword.Password;
        MalwareVaultPassword.Clear();
        SetMalwareBusy(true);
        try
        {
            var result=await Task.Run(()=>EncryptedRecovery.Transfer(source,destination,password,hash,restore));
            if(!windowClosed){MalwareVaultStatus.Text=result;MalwareRestoreHash.Text=hash;}
        }
        catch(Exception){if(!windowClosed)MalwareVaultStatus.Text="Vault operation failed; inspect destination.";}
        finally{if(!windowClosed)SetMalwareBusy(false);}
    }
}

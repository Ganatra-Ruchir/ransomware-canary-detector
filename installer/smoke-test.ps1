$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$setup = Join-Path $root 'installer-output\SentinelPC-Setup.exe'
$dir = Join-Path $env:RUNNER_TEMP ('sentinel-install-' + [guid]::NewGuid().ToString('N'))
$desktop = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Sentinel PC.lnk'
$start = Join-Path ([Environment]::GetFolderPath('Programs')) 'Sentinel PC.lnk'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{851D5D3B-C9E5-4E6A-B79F-B8AA453B8D01}_is1'
if ((Test-Path $desktop) -or (Test-Path $start) -or (Test-Path $key)) { throw 'Expected clean disposable runner' }
function Run-Checked($file,$arguments) {
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    if (!$p.WaitForExit(120000)) { throw "Timed out: $file" }
    if ($p.ExitCode -ne 0) { throw "Exit $($p.ExitCode): $file" }
}
$argsInstall = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/TASKS=desktopicon',('/DIR="' + $dir + '"'))
Run-Checked $setup $argsInstall
$exe = Join-Path $dir 'Sentinel.Desktop.exe'
if (!(Test-Path $exe) -or !(Test-Path $key)) { throw 'Installation registration or app missing' }
$shell = New-Object -ComObject WScript.Shell
foreach ($link in @($desktop,$start)) {
    if (!(Test-Path $link) -or $shell.CreateShortcut($link).TargetPath -ne $exe) { throw "Incorrect shortcut $link" }
}
Write-Output 'PASS installed application, HKCU registration and both shortcuts'
$p = Start-Process -FilePath $exe -PassThru
$deadline = (Get-Date).AddSeconds(30)
do { Start-Sleep -Milliseconds 300; $p.Refresh() } while (!$p.HasExited -and $p.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline)
if ($p.HasExited -or $p.MainWindowHandle -eq 0) { throw 'Installed desktop window did not open' }
if (!$p.CloseMainWindow() -or !$p.WaitForExit(15000)) { throw 'Installed application failed graceful close' }
Write-Output 'PASS installed application window opened and closed'
$marker = Join-Path $dir 'user-owned-test.txt'
Set-Content -LiteralPath $marker -Value 'preserve me'
Run-Checked $setup $argsInstall
if ((Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve me') { throw 'Reinstall changed unrelated file' }
$uninstall = Get-ChildItem -LiteralPath $dir -Filter 'unins*.exe' | Select-Object -First 1
if (!$uninstall) { throw 'Uninstaller missing' }
Run-Checked $uninstall.FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
if ((Test-Path $exe) -or (Test-Path $desktop) -or (Test-Path $start) -or (Test-Path $key)) { throw 'Uninstall did not remove tracked installation' }
if (!(Test-Path $marker) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve me') { throw 'Uninstall removed unrelated file' }
Write-Output 'PASS reinstall and uninstall preserve unrelated user file'
# The disposable runner owns this unique temporary directory. Leave the marker and
# directory for runner cleanup rather than deleting anything the uninstaller preserved.


# Disposable CI-only rehearsal. Never publish the old-version fixture.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or !$env:RUNNER_TEMP) { throw 'Run only on disposable GitHub Actions Windows runner' }
$root = Split-Path -Parent $PSScriptRoot
$fixture = Join-Path $env:RUNNER_TEMP ('sentinel-upgrade-' + [guid]::NewGuid().ToString('N'))
$oldPayload = Join-Path $fixture 'old-publish'
$oldOutput = Join-Path $fixture 'old-setup'
$target = Join-Path $fixture 'installed'
$version = ([xml](Get-Content (Join-Path $root 'Sentinel.Desktop\Sentinel.Desktop.csproj') -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$' -or [version]$version -le [version]'0.0.9') { throw 'Expected current version above fixture version' }
$oldVersion = '0.0.9'
$oldSetup = Join-Path $oldOutput 'SentinelPC-Setup.exe'
$newSetup = Join-Path $root 'installer-output\SentinelPC-Setup.exe'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{851D5D3B-C9E5-4E6A-B79F-B8AA453B8D01}_is1'
$desktop = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Sentinel PC.lnk'
$start = Join-Path ([Environment]::GetFolderPath('Programs')) 'Sentinel PC.lnk'
if ((Test-Path $key) -or (Test-Path $desktop) -or (Test-Path $start)) { throw 'Expected clean runner after lifecycle test' }
if (!(Test-Path $newSetup)) { throw 'Current candidate installer missing' }
New-Item -ItemType Directory -Path $fixture | Out-Null
dotnet publish (Join-Path $root 'Sentinel.Desktop') -c Release -r win-x64 --self-contained true "-p:Version=$oldVersion" -o $oldPayload
if ($LASTEXITCODE -ne 0) { throw 'Fixture publish failed' }
$compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($compiler) { $iscc = $compiler.Source } else { $iscc = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Inno Setup 6\ISCC.exe' }
& $iscc "/DAppVersion=$oldVersion" "/DPayloadDir=$oldPayload" "/DSetupOutputDir=$oldOutput" (Join-Path $PSScriptRoot 'SentinelPC.iss')
if ($LASTEXITCODE -ne 0 -or !(Test-Path $oldSetup)) { throw 'Fixture setup compilation failed' }
function Run-Checked($file,$arguments) {
    $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    if (!$p.WaitForExit(120000)) { throw "Timed out: $file" }
    if ($p.ExitCode -ne 0) { throw "Exit $($p.ExitCode): $file" }
}
$installArgs = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/TASKS=desktopicon',('/DIR="' + $target + '"'))
function Assert-Version($expected,$payload) {
    $actual = (Get-ItemProperty -LiteralPath $key).DisplayVersion
    if ($actual -ne $expected) { throw "Registration expected $expected, found $actual" }
    $dll = Join-Path $target 'Sentinel.Desktop.dll'
    $assembly = [Reflection.AssemblyName]::GetAssemblyName($dll).Version.ToString(3)
    if ($assembly -ne $expected) { throw "Assembly expected $expected, found $assembly" }
    foreach ($name in @('Sentinel.Desktop.dll','Sentinel.Desktop.exe','Sentinel.Core.dll')) {
        $expectedHash = (Get-FileHash -LiteralPath (Join-Path $payload $name) -Algorithm SHA256).Hash
        $actualHash = (Get-FileHash -LiteralPath (Join-Path $target $name) -Algorithm SHA256).Hash
        if ($expectedHash -ne $actualHash) { throw "Installed payload mismatch: $name" }
    }
    $exe = Join-Path $target 'Sentinel.Desktop.exe'
    $p = Start-Process -FilePath $exe -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    do { Start-Sleep -Milliseconds 300; $p.Refresh() } while (!$p.HasExited -and $p.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline)
    if ($p.HasExited -or $p.MainWindowHandle -eq 0) { throw "Version $expected failed to open" }
    if (!$p.CloseMainWindow() -or !$p.WaitForExit(15000)) { throw "Version $expected failed graceful close" }
    Write-Output "PASS registered version, byte identity and actual window: $expected"
}
Run-Checked $oldSetup $installArgs
Assert-Version $oldVersion $oldPayload
$marker = Join-Path $target 'user-owned-test.txt'
Set-Content -LiteralPath $marker -Value 'preserve across versions'
Run-Checked $newSetup $installArgs
Assert-Version $version (Join-Path $root 'publish')
if ((Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve across versions') { throw 'Upgrade changed unrelated data' }
# Deliberate recovery rehearsal; this is not automatic update code or an authorized production downgrade.
Run-Checked $oldSetup $installArgs
Assert-Version $oldVersion $oldPayload
if ((Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve across versions') { throw 'Recovery changed unrelated data' }
$uninstall = Get-ChildItem -LiteralPath $target -Filter 'unins*.exe' | Select-Object -First 1
if (!$uninstall) { throw 'Recovery uninstaller missing' }
Run-Checked $uninstall.FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
if ((Test-Path $key) -or (Test-Path $desktop) -or (Test-Path $start) -or (Test-Path (Join-Path $target 'Sentinel.Desktop.exe'))) { throw 'Recovery uninstall incomplete' }
if (!(Test-Path $marker) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne 'preserve across versions') { throw 'Uninstall changed unrelated data' }
Write-Output 'PASS distinct version upgrade, explicit recovery rehearsal and uninstall preserve unrelated data. Unsigned fixture; not interrupted-install recovery or signed rollout.'

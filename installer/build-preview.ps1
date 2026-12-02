$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($compiler) { $iscc = $compiler.Source } else { $iscc = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Inno Setup 6\ISCC.exe' }
if (!(Test-Path -LiteralPath $iscc)) { throw 'Inno Setup 6 compiler unavailable' }
$version = [xml](Get-Content (Join-Path $root 'Sentinel.Desktop\Sentinel.Desktop.csproj') -Raw)
$version = $version.Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid application version' }
& $iscc "/DAppVersion=$version" (Join-Path $PSScriptRoot 'SentinelPC.iss')
if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed' }
$setup = Join-Path $root 'installer-output\SentinelPC-Setup.exe'
if (!(Test-Path -LiteralPath $setup)) { throw 'Installer missing' }
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
"$hash  SentinelPC-Setup.exe" | Set-Content (Join-Path $root 'installer-output\SHA256SUMS.txt') -Encoding ascii
Write-Output "Built unsigned development installer $version"

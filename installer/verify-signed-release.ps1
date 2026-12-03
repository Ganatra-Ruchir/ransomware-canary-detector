param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$PublisherCertificateSha256,
    [Parameter(Mandatory=$true)][string[]]$Files
)
$ErrorActionPreference = 'Stop'
if ($Files.Count -lt 1) { throw 'No files supplied' }
foreach ($file in $Files) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing file: $file" }
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    if ($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or !$sig.TimeStamperCertificate) {
        throw "Trusted timestamped Authenticode signature required: $file ($($sig.Status))"
    }
    $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sig.SignerCertificate.RawData))
    if ($actual -ne $PublisherCertificateSha256) { throw "Publisher certificate pin mismatch: $file" }
    Write-Output "PASS timestamped trusted publisher signature: $file"
}

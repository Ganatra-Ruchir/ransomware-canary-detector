# Windows distribution

## Development installer

The Windows CI artifact `sentinel-pc-setup-unsigned` contains `SentinelPC-Setup.exe` and `SHA256SUMS.txt`. This is an unsigned preview, not a trusted production release. Do not disable Windows security to run it.

Build locally on Windows with .NET 10 and Inno Setup 6:

```powershell
dotnet publish Sentinel.Desktop -c Release -r win-x64 --self-contained true -o publish
pwsh -File installer/build-preview.ps1
```

The wizard installs for the current user under LocalAppData by default, creates a Start menu shortcut, optionally creates a desktop shortcut, and registers an uninstaller in Settings > Installed apps. No administrator access, startup service or scheduled task is requested. The wizard may close a running instance during replacement; save work and close the app first. Uninstall removes tracked application files, not user-created files.

Windows CI tests the actual installer, shortcut targets, launch, reinstall and uninstall. It does not validate every Windows edition or accessibility scenario.

## Updates

Opt-in release discovery checks only the repository's fixed GitHub HTTPS API, immediately and every six hours while open. It sends no device inventory, file contents or identifiers; GitHub receives ordinary network request metadata. No network request occurs by default. Drafts, prereleases and downgrades are ignored. A newer version notice is not a trust verdict. No automatic downloading or installation is enabled in this preview. The official release page may be opened manually.

## Trusted release gate (not provisioned)

A trusted code-signing certificate issued to the actual publisher, with its private key held by that publisher, is required. Do not create a self-signed certificate or import an untrusted root just to make the UI look trusted. No credentials or private keys belong in this repository or in CI logs.

For a publisher-controlled Windows signing workstation:

1. Build and review the self-contained payload; sign Sentinel.Desktop.exe with the provisioned Authenticode signing identity using the Windows SDK SignTool, SHA-256 and an approved RFC 3161 timestamp service.
2. Configure Inno Setup compiler SignTool name `sentinel` to sign using that same identity and timestamp service. Build with `/DSignedBuild` and the matching `/DAppVersion`; the script signs both setup and uninstaller. Keep signing keys outside the source tree.
3. Obtain the SHA-256 certificate pin from an independently verified publisher certificate. Run `pwsh -File installer/verify-signed-release.ps1 -PublisherCertificateSha256 <PIN> -Files <APP_EXE>,<SETUP_EXE>,<INSTALLED_UNINSTALLER_EXE>` from PowerShell with actual paths (or invoke the script directly with a PowerShell array). The verification fails unless Windows accepts the signature, a timestamp certificate is present, and the exact signer certificate matches the pin. Check signing/timestamp validity and revocation separately with the signing workstation policy.
4. Re-run lifecycle tests on the exact signed package and generate new SHA-256 checksums after signing. Obtain explicit release approval. Do not distribute an unsigned artifact as a trusted release.

Automatic installation remains disabled until a stable approved release channel, authenticated publisher pin/rotation strategy, rollback/recovery behavior, and signed-update integration tests are available. This gate is not evidence of a signed product.

## Update recovery rehearsal and release gates

The core update preparation check requires a signed newer candidate and a signed reference for the exact installed version, with both package streams matching their declared sizes and SHA-256 fingerprints. It does not launch installers. Windows CI rehearses an actual distinct-version upgrade and explicit reinstall of an older unsigned fixture on a disposable runner, checking registration, installed byte identity, window launch and preservation of an unrelated file. The fixture is never uploaded. This is not a signed rollout, crash-safe recovery or an automatic downgrade mechanism. Production installation still requires trusted publisher keys and Authenticode, independently reviewed key rotation/revocation, final handle-bound verification, explicit approval and interrupted-install recovery testing.

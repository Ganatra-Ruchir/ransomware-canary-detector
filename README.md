# Sentinel PC

**A local Windows device-intelligence workspace, evolving from Ransomware Canary Detector.**

[![Checks](https://github.com/Ganatra-Ruchir/ransomware-canary-detector/actions/workflows/sentinel.yml/badge.svg?branch=main-1)](https://github.com/Ganatra-Ruchir/ransomware-canary-detector/actions/workflows/sentinel.yml)

Understand what runs on your PC, what is installed, which TCP connections are visible and what changed since a session baseline. The development preview uses read-only observation by default, with opt-in single-file polling and explicitly confirmed new-file copies. It includes an on-demand Windows antimalware provider review, but is not an independent antivirus or continuous protection product.

## Try it on Windows

Requires the .NET 10 SDK for development. From the repository root:

```powershell
dotnet run --project Sentinel.Desktop
dotnet run --project Sentinel.Tests -c Release
```

Windows CI builds a self-contained x64 preview and a single per-user `SentinelPC-Setup.exe` with an installation wizard, shortcuts and tracked uninstall. Both are unsigned development artifacts, not trusted releases. See [Windows distribution](installer/README.md) for build, lifecycle tests, opt-in release checks and publisher signing requirements. Do not disable Windows security to run them.

## Working in the first foundation

| Area | Capability |
| --- | --- |
| Overview | Actual snapshot counts, reported Windows Security Center provider states, evidence-led review items and explicit partial/unavailable states |
| Applications | Read-only registry uninstall entries, declared version and publisher |
| Processes | Names, PIDs, working sets and start times where accessible |
| Internet | TCP endpoints/state and UDP bound endpoints, with Windows-reported owner PIDs (IPv4/IPv6); no UDP peer or traffic observation |
| Storage | Fixed-drive space, bounded selected-folder metadata review and same-size candidates and explicitly selected SHA-256 comparison; no automatic cleanup |
| Malware scan | Local file and bounded folder scans, optional Windows AMSI, signature-verified hash packs, advisory indicators, opt-in session change review, manually approved reversible file rename (not hardened quarantine). [Scope and limits](docs/MALWARE-SCAN.md) |
| File review | Explicitly selected local file SHA-256 (64 MiB cap), compare with supplied trusted fingerprint; no malware verdict |
| Passports | Process instances correlated by PID and start time across bracketed TCP and UDP observations; consecutive session sample count and observed peaks; explicitly selected disk executable evidence |
| Timeline | Last 500 session snapshot, comparison and monitor transition records, clearable; detailed events remain in memory |
| Device history | Last 120 aggregate snapshots, explicitly save to a new local JSON file and import; origin not authenticated |
| Signature review | User-selected EXE/DLL, local Windows embedded Authenticode policy check; no live revocation or catalog coverage |
| Folders | Opt-in nonrecursive selected-folder metadata observation, event type policy, stop and clear, bounded history; no blocking |
| Canary | Explicitly select one existing test file up to 1 MiB; poll every five seconds while open; latch observed fingerprint differences; no prevention or ransomware verdict |
| Message review | Local user-pasted text or selected UTF-8 TXT / restricted plain-text EML, explainable credential/payment/pressure and link indicators; no email account access, network lookup or trained classifier |
| Recovery | Verified copy or restore of one file or up to 16 selected files (64 MiB each); export complete batch fingerprints and check explicitly selected files against a saved reference; never overwrite |
| Changes | Compare registry entries, process identities and fixed-drive free space with an in-memory baseline |

The UI does not request administrator access, automatically store snapshots on disk or transmit telemetry. Optional update discovery contacts GitHub only after explicit opt-in; automatic installation remains disabled. No fake health scores. The prior Python ZIP remains archived in the repository; it is not used by this app.

## Architecture

```mermaid
flowchart LR
  A[Read-only Windows / .NET probes] --> B[Bounded snapshot]
  B --> C[Native WPF overview and detail tabs]
  B --> D[Session baseline]
  D --> E[Conservative difference report]
  B --> E
```

## Next stages

Application behavior passports with verified executable identity, supported process-to-network attribution, package inspection, consented file monitoring and canary tests, device security status, email file import, incident correlation, safe backup readiness and reversible user-approved policies. Local model research and trusted installer distribution require separate validation.

See [trust model](docs/THREAT-MODEL.md). Windows Defender should remain active. No claim of full protection, independent audit, signed release or real-world malware effectiveness.

[MIT license](LICENSE).

## Additional antivirus preview

Encrypted recovery copies, opt-in refresh of a local signed hash-pack file, and experimental user-trained static-feature model scoring are available in Malware scan. Windows Security opens the existing provider settings; Sentinel does not intercept system-wide execution. No publisher certificate, independent malware corpus or hosted signature service is included. See [limits and setup](docs/MALWARE-SCAN.md).

## Native UI verification

Windows CI runs `dotnet run --project Sentinel.UiSmoke -c Release -- ui-captures`, opening the actual WPF window, checking tab layout at normal and minimum window sizes, exercising baseline and message controls, and producing PNG client-area captures. These captures are runtime evidence, not an independent accessibility or interactive usability audit. See the `sentinel-wpf-runtime-captures` workflow artifact.

### Session behavior passports

Each stable process instance can accumulate consecutive snapshot counts and sampled peak working-set memory, TCP endpoints and UDP binds. Unknown values stay unknown, partial network counts may be lower bounds, and missing or ambiguous process identities reset the sequence. Clear the history at any time; it is memory-only and not an app-wide identity or threat verdict.

### Process executable evidence

Select a process in Passports and explicitly approve inspection. Windows is queried using limited process-query access and the creation timestamp must match the snapshot. The displayed path and bounded SHA-256 / cached signature checks describe the on-disk file, not the loaded process memory. Access-denied and stale identities remain unknown; no elevation, command-line inspection or memory reading. Paths are not exported in aggregate device history.

## Release readiness

See [release checklist](docs/RELEASE-READINESS.md) for verified scope and outstanding gates. This preview is not a production antivirus.

Opt-in periodic snapshots run once per minute while the window is open. Stopping discards an in-flight periodic result; it is not background protection. The Windows core test suite includes a 60-second acquisition/watcher lifecycle soak with measured resource counts; this is not a long-duration stability claim.

### Digital twin and review policy

Compare the latest snapshot with a retained earlier observation in Timeline → Digital twin. Up to 12 detailed observations remain in session memory; clearing removes the comparison history, not previously exported aggregate history. Incomplete observations never imply an exact count change. Security Center state changes do not establish causation. Overview → Session review policy adjusts the periodic interval and storage advisory threshold with explicit approval and one-step undo. Applying a policy never starts monitoring or modifies Windows settings.

Timeline → Incident context groups selected canary changes and coverage warnings with nearby snapshot observations (two minutes either side). This is temporal context, not malware detection or process attribution. Clearing the timeline also clears this view.

### Experimental local text model

Messages → Run experimental local model uses a trained, offline hashed-feature naive Bayes model. Training and evaluation used the historical [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) (CC BY 4.0). The deterministic grouped holdout contained 1010 messages; precision 89.00%, recall 88.12%, F1 88.56%, false-positive rate 1.21% before runtime abstention. [Benchmark and provenance](research/sms-model-benchmark.json), [reproduction script](research/train-sms-model.mjs). The model cannot establish whether a message is safe, detect malware, or reliably identify modern scams. No raw training messages are bundled. The score is not a calibrated probability; unsupported text is declined.

External stress check: the frozen model flagged 221 of 569 distinct English reported smishing messages from a first-file-slice sample of the [ACM IMC 2025 dataset](https://doi.org/10.1145/3730567.3764431) (38.84%, including 6 abstentions as not flagged). This exposes domain shift and is a positive-only convenience sample, not a representative accuracy estimate or independent audit. No model tuning followed this check.

### Online signature refresh and external evaluation
Opt in to a publisher-supplied raw GitHub HTTPS JSON pack and independently obtained public key. No feed is configured by default. The experimental model can evaluate a separate group-disjoint labeled CSV without retraining. See [malware review](docs/MALWARE-SCAN.md) and [EMBER feature preparation](research/EMBER-EVALUATION.md). No independently measured malware accuracy yet.

## Visual command center
The overview presents five snapshot KPIs, five real-data charts (process working sets, TCP states, drive usage, declared publishers, and session TCP history), and a schematic animated network globe. The globe is not a map of peer locations or live packet flow. Incomplete history is shown as gaps; no invented health scores. Motion respects Windows animation settings and can be switched off. Runtime UI smoke tests generate overview captures.

### Investigation visuals
Internet → Peer map plots exact TCP peers from an explicitly imported local `ip,latitude,longitude` CSV (up to 512 rows), never sends addresses to a geolocation service and never invents locations. It is a coordinate grid, not a street map or route. Timeline → Digital twin includes a native rotatable 3D schematic of four observed device layers, with gray incomplete coverage. Timeline → Incident context animates the selected observation review workflow, not actual attacker movement or causation. Animation is optional and respects Windows animation preferences. No external map tiles or telemetry.

## Champagne & burgundy desktop preview (0.2.0)
The native Windows home screen follows the approved visual direction: horizontal navigation, five equal evidence KPIs, three hero panels, and five distinct charts. Narrow windows reflow; every original feature remains accessible through the top navigation and More tools. Scan buttons open the existing explicit file/folder selection, not a full-system scan. Counts reflect retained scan results or captured snapshots, never mockup data. The globe is a schematic with optional imported coordinates; no country attribution or packet routes are guessed. The 3D twin is an observation-based device schematic, not a replica of hardware. Decorative animation can be stopped and respects Windows motion preferences. No production protection claim, trusted publisher signature, or fabricated AI percentage. CI captures wide, standard and compact native windows and builds the unsigned installer.

# Release readiness — development preview

This checklist distinguishes implemented code from independent validation. Do not call this product an antivirus or certify that it has no bugs.

| Area | Implemented scope | Outstanding release gate |
| --- | --- | --- |
| Device inventory | Registry entries, processes, TCP and UDP owner observations, drives | Complete package coverage and cross-restart executable identity; consecutive process-instance behavior history implemented |
| Windows protection status | Native Security Center category reports; non-success status unavailable | Real Windows client testing, independent security assessment |
| Digital twin | Session timeline, bounded 12-observation detailed comparison, security-state transitions, explicit export/import of aggregate history | Authenticated detailed cross-session evidence remains pending |
| File and folder observation | Explicit selected scope; canary polling; metadata watcher | Opt-in periodic snapshots and reversible session review settings; continuous service and prevention not implemented; additional threat model and validation required |
| Storage | Selected-folder size review and same-size candidates | Selected SHA-256 comparison implemented; broader safe diagnostics and filesystem alias awareness outstanding |
| Message review | Deterministic local indicators; selected TXT/restricted EML import | Experimental trained historical SMS model; external positive-only stress sample measured; representative modern-scam evaluation and independent audit pending |
| Recovery | Verified one-file or selected batch copy, no overwrite | Integrity reference export and selected-file verification; full-system backup, authenticated manifests and restore drills on separate media remain pending |
| Updates | Opt-in discovery; execution disabled | Authenticated publisher identity and signed-update rollout/rollback tests |
| Installer | Current-user setup, shortcuts and tracked uninstall; CI lifecycle test | Publisher signing and Windows client compatibility matrix |
| Quality | Unit and native integration tests, WPF smoke and runtime capture; bounded malformed inputs and repeated captures | 60-second resource smoke added; long-duration soak, full resource profiling, accessibility review, independent audit |

Build and run CI on the exact release commit. A successful CI run is evidence only for the tests it actually executes. The unsigned setup artifact is a development preview. No production release until the relevant gates are satisfied.

External blockers: provision an actual trusted code-signing identity controlled by the publisher; obtain independent security review and access to representative Windows client machines. Do not bypass security settings or self-sign to pretend publisher trust. Do not claim malware detection effectiveness without independent, representative evaluation.

Signed-update verification foundation: detached ECDSA P-256 manifest signatures, independently supplied public key, strict product/version/size/hash checks and bounded package verification. Test keys are ephemeral fixtures only. No production key is embedded; downloading and installation remain disabled. Publisher key provisioning, rotation, revocation, Authenticode, and rollback-safe installation are outstanding.

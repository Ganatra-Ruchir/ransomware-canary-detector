# Independent review gates

These are acceptance requirements, not completed audits. The developer's own CI and review are not independent certification.

## Security reviewer

Review the exact commit and hashes of the installer and executable. Assess threat model and trust boundaries, Windows least privilege, local path/reparse/alias handling, concurrent file changes, package signature and trust-key provisioning, downgrade and recovery handling, dependency provenance, consent and data retention. Exercise failures without real malware, disabling defenses, or accessing personal accounts. Record reproducible findings, severity, remediation and retest results. Require zero unresolved critical/high findings before recommending a production release; lower severity exceptions require explicit approval.

## Accessibility reviewer

Use representative Windows client machines, including 125% and 200% scaling. Test all views using keyboard only and Narrator, focus visibility/order, accessible names/roles/status announcements, dialogs, high contrast, zoom/scaling, readable text and recovery from errors. Record exact Windows version, assistive technology, app commit, screenshots where appropriate, reproduction steps and retests. Automated WPF automation-name, pattern and keyboard-focus smoke tests are limited checks, not a replacement for independent evaluation.

## Signing

Publisher must provision and control a trusted Authenticode identity and independently approved update verification key. No private keys in GitHub source, chat, artifacts or logs. Verify timestamp and publisher pin; use a signed installer and signed application/uninstaller, verify hashes after signing, and rerun lifecycle and recovery tests. No unsigned artifact may be called a trusted release.

## Model evaluation

Use independently curated, representative labeled contemporary scam and legitimate messages, with source/time/family separation and duplicate checks against all training and tuning material. Freeze the model before testing. Report counts, precision, recall, false-positive rate, abstention, confidence intervals and subgroup coverage. An independent evaluator should reproduce deployed C# predictions rather than relying only on a training script. No safety verdict or automatic action based on the model.

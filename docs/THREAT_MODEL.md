# SealWatch threat model

## Assets and adversaries

Assets are monitored file state, signed baselines, log history, the private signing key, and independent anchors. A remote attacker may edit monitored files but has no key. A local root attacker can alter local files and stop scans. An insider with the key can produce valid signatures. An auditor has the public key and exported artifacts, not the host's private key.

## Intended guarantees

- Edits, reordering, and deletion of middle signed log entries are detected by chain/signature verification.
- Deleting the newest entries or rolling back a local log is detected only when an independent anchor covering those entries is available.
- Entries bind host ID, monitored root, key fingerprint, baseline hash, findings digest, and sequence.
- Verification can run offline with the public key and exported bundle.
- Unreadable and unstable scan paths are explicit and affect the exit status.

## Non-guarantees and residual risk

| Risk | Reason / mitigation |
|---|---|
| Root plus private key/passphrase | Can create valid history; anchors limit rewriting of entries already anchored. |
| Key compromise before first external anchor | No external checkpoint yet; initialize only from a known-clean system and anchor immediately. |
| Compromised scanner, Python, cryptography, or kernel | The tool trusts its execution environment; verify a bundle on a separate trusted machine. |
| Rootkit hides files | The scanner relies on kernel filesystem views; out of scope. |
| Dirty initial baseline | Existing compromise is recorded as normal; review the host before `init`. |
| No forward security | Stolen key can forge future entries; key rotation/forward-secure signing are future work. |
| Local anchor channel | A root attacker can alter a normal local file; use a genuinely independent destination. |
| SMTP mailbox/provider compromise | An attacker may alter or suppress external messages; use an independently controlled mailbox. |
| Local clock manipulation | Times are claimed; anchor receiver time is preferable. |
| Benign changes resemble attacks | Findings and risk tags require human review. |

## Design decisions

SHA-256 and Ed25519 come from standard libraries (`hashlib`, `cryptography`). Signed JSON is canonical and rejects floats and duplicate keys. Paths are base64-encoded filesystem bytes. Signatures use purpose-specific prefixes. Symlinks are never followed; regular-file hashing uses `O_NOFOLLOW`, file descriptors, and before/after metadata comparisons. Local state is mode-restricted and written atomically where possible.

This document describes intended behavior. A guarantee should be claimed only after the corresponding tests pass on the supported Linux environment.

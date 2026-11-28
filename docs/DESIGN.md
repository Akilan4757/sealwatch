# Design overview

## Data flow

The scanner walks a root with `os.fwalk`, captures types and metadata using non-following operations, streams SHA-256 for stable regular files, and emits records sorted by raw path bytes. The baseline module serializes those records canonically, hashes the JSONL file, signs its header, and links each baseline version to its predecessor.

The diff module compares the current scan to the chosen baseline. The risk module adds explainable heuristic labels. A findings file records the observation and its digest is bound into a signed log entry. Each log entry includes the previous entry hash; Ed25519 signs the resulting entry hash with a domain label. A verifier recalculates every hash and checks the chain, signatures, referenced baselines, and findings files.

Anchors copy `(host, key fingerprint, sequence, entry hash)` to an independent channel. File append and verified SMTP are supported. A channel on the monitored host is not independent of a root attacker.

## Important limits

The scanner is scheduled/manual rather than real time. Host timestamps are claimed. Hash chains do not detect tail truncation without an anchor. The private key is not forward-secure. The host kernel and Python runtime are trusted during scanning. Heuristic risk labels do not infer intent.

## State layout

The state directory contains a random host ID, private/public keys, numbered baseline headers and records, JSONL log, findings, anchor pending/sent queues, and optional TOML configuration. Private keys, secrets, and configuration secrets are excluded from exported verification bundles.

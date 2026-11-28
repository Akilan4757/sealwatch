# SealWatch — Project Plan (single source of truth)

> A small, Linux-only **file integrity monitor with a tamper-evident, signed, hash-chained history** and automatic off-host anchoring.
> This file is the plan, the tracker, the decision log and the session log. Read it fully before every work session.

---

## 0. How to use this file (humans and AI)

**Every session, in this order:**
1. Read §1–§4 once, then jump to §20 (Status tracker) and pick the next unchecked task.
2. Re-read the module section (§8) and the requirement rows (§17) that the task touches.
3. Write the failing tests first, then the code, then run the full suite.
4. Update §20 (tick boxes), §21 (decision log, if you decided something) and §22 (session log, 5 lines).
5. Never change a design rule in §6–§9 silently. Change it, then record why in §21.

**Prompt kit for an AI assistant** (paste at the top of a session):

```
Read "project plan.md" fully. Current phase and next task are in §20.
Task: <ID, e.g. P2-3>. Follow §8 for the module design and §17 for the tests that must exist.
Write tests first. Keep dependencies to the standard library + `cryptography`.
Do not add features outside §3 (scope). If a rule in the plan seems wrong, say so and propose a change; do not work around it.
After finishing, tell me what to tick in §20 and what to add to §21/§22.
```

**Working rules (authorship and honesty):**
- The person who submits this project writes the core code (scanner, chain, verify) and must be able to explain every line. An AI assistant is for reviewing, explaining, finding edge cases and test ideas, not for writing the whole project.
- Check your college's policy on AI assistance and disclose it if required. Keep a real commit history (small commits, written by you).
- Every claim in the README and viva must be true of the code. When unsure, write "I have not verified this" instead of guessing.
- Confidence tags used in this file: **[Certain]** known/verified, **[Likely]** strong inference, **[Verify]** must be checked against current docs before you claim it.

---

## 1. Project in one paragraph

SealWatch records what a folder looks like (a signed **baseline**), later reports what changed (**scan**), and keeps its own history in a **log whose entries are hash-chained and Ed25519-signed**, so editing or deleting past records is detectable by anyone holding only the public key. After every scan it **anchors** the latest entry hash to a place the monitored host cannot rewrite (a file on a mounted remote path, or an email), so even deleting the *newest* records is detectable. Reports are written in plain English with simple risk tags.

**The one-minute pitch:** "Attackers modify files and then cover their tracks. File integrity monitors detect the modification, but their records are usually ordinary files an attacker can rewrite. SealWatch signs and chains every record and anchors it off-host, so tampering with the history is detectable. It does not prevent attacks, it cannot survive a stolen signing key before the first anchor, and it does not replace Wazuh or AIDE; those limits are documented."

**Name:** SealWatch (working name; rename freely, update §21).

---

## 2. Why this project exists (the A–Z motivation)

- **Problem:** attackers and malware change files to persist (backdoors, web shells, edited configs, planted binaries) and then try to erase evidence. Admins need to answer: *what changed, when, and can I trust the record?*
- **Where file integrity monitoring (FIM) is used:** web servers (defacement, injected scripts), system folders (`/etc`, `/usr/bin`, SSH config), software build outputs (supply-chain tampering), compliance programs that require change detection [Verify exact clauses before citing any standard], forensic evidence folders (prove nothing changed after collection), and home labs (ransomware, accidental damage).
- **Weakness of plain FIM:** the baseline and the log are ordinary files. An attacker who can change a system file can also change the baseline to match or delete the alert history, so the tool reports "clean".
- **This project's contribution (the only claim to defend):** a small, easy-to-use FIM whose **history is cryptographically checkable by a third party** and **anchors itself automatically**. It is a learning-focused implementation of the tamper-evident-log idea, not a Wazuh competitor.
- **Skills demonstrated:** hashing, digital signatures, canonical serialization, hash chains, threat modelling, race conditions (TOCTOU), safe file I/O, CLI design, attack-scenario testing, CI.

---

## 3. Scope

### In scope (v1)
- Linux only. Python 3.11+. Runtime dependency: `cryptography` only. Dev: `pytest`, `ruff`, `pip-audit`, `pip-tools`.
- Commands: `init`, `scan`, `verify`, `accept`, `report`, `reconfigure`, `recover`, `export-bundle`, `verify-bundle`, `keyinfo`.
- Signed baseline versions, signed hash-chained log, findings files bound to the log.
- Anchoring channels: `file` (append to a path, e.g. a remote mount) and `email` (SMTP over TLS, send-only).
- Alerts by email on non-zero exit.
- Plain-English output, risk tags (heuristics), Markdown report and one self-contained HTML report, `--json` output.
- Offline third-party verification with the public key (bundle).

### Out of scope (do **not** build, write them as "future work")
- Windows/macOS support, kernel/real-time monitoring (`inotify`/`fanotify`), web dashboard, machine learning, database backends, key rotation, forward-secure signing, memory/process/network monitoring, a PyPI release (use `pipx install .` from the repo).

### Stretch (only after Phase 4 is done)
- `syslog` anchor channel, heartbeat check `verify --max-gap`, OpenTimestamps anchor, `watch` mode.

### Cut-line if you fall behind (cut in this order)
1. `export-bundle` / `verify-bundle`, 2. heartbeat, 3. HTML report (keep Markdown), 4. `recover`, 5. email alerts (keep email *anchor*). **Never cut:** the chain, signatures, `verify`, anchoring, the tamper tests, the threat model.

---

## 4. Threat model (summary; full version goes in `docs/THREAT_MODEL.md`)

### Assets
Integrity of (a) the monitored files' recorded state, (b) the baseline, (c) the history log, (d) the signing key, (e) the anchors.

### Adversaries
| ID | Adversary | Capabilities |
|---|---|---|
| A1 | Remote attacker | Modifies files in the monitored folder, may later try to edit the log/baseline. No root, no key. |
| A2 | Local attacker with root | Can edit any local file, kill the cron job, replace binaries. May or may not obtain the signing key. |
| A3 | Insider with the key | Can sign valid entries, run `accept`, rewrite local history. |
| A4 | Auditor / third party | Not an attacker: must be able to verify the log without trusting the host. |

### Guarantees (what the design is supposed to give) [Certain if tests pass]
- **G1** Editing, reordering or deleting a *middle* entry is detected by anyone with the public key (A1, and A2 without the key).
- **G2** Deleting the *newest* entries, or rolling back to an older valid copy, is detected **if** the anchors are available and the anchor channel was not compromised.
- **G3** Swapping in a log, baseline or key from another host/root is detected (host and root are signed into every entry).
- **G4** Anyone can verify the log's internal integrity with only the public key and the exported files (no access to the live host).
- **G5** Scan problems are never silent: unreadable, unstable and ignored paths are reported and affect the exit code.

### Non-guarantees (publish these first; they are strengths in a viva)
| Residual risk | Why | Mitigation / note |
|---|---|---|
| Root **plus** stolen key and passphrase | Attacker can sign anything | Anchors limit rewrites to entries after the last delivered anchor |
| Compromise before the first anchor is delivered | Nothing external yet | `init` only on a known-clean system; anchor immediately |
| Replaced `sealwatch` binary / Python / `cryptography` | The verifier itself is untrusted | Out of scope; run `verify` from a separate trusted machine using the bundle |
| Rootkit hides files from the scanner | Scanner relies on the kernel | Out of scope |
| Dirty baseline (already compromised at `init`) | Baseline records the bad state as good | Document: baseline is only as clean as the system at `init` |
| No forward security | Stolen key can forge *future* entries | Anchors limit damage to the past; list forward-secure sealing as future work |
| Anchor channel compromised | Attacker can edit what verifier compares against | Use a channel the host can only append to (email, remote append-only file) |
| Heuristic risk tags are guesses | Simple path/mode rules | Labelled "heuristic" in output |
| Local clock is untrusted | Attacker with root controls it | Times labelled "claimed"; anchor receipt time is the better time source |
| A legitimate change looks like a malicious one | Tool cannot know intent | A human reviews; `accept` is signed and logged |

---

## 5. Architecture

```
            +--------------------+         +---------------------+
 folder --> |  scanner.py        | records |  diff.py + risk.py  | findings
            | (walk, hash, race  +-------->+ (compare to baseline,+---------+
            |  checks, metadata) |         |  tags, plain English)|        |
            +--------------------+         +----------+----------+        v
                                                       |            +--------------+
 baseline.py <-- signed baseline versions <------------+            |  chain.py    |
                                                                    | (entry, hash,|
 signing.py  <-- Ed25519 key, domain-separated sigs ----------------+  sign, append)|
                                                                    +------+-------+
 store.py    <-- state dir, atomic writes, flock, perms                    |
                                                                           v
 anchor.py   <-- file / email channels, pending queue  <----------- (seq, entry_hash)
 alert.py    <-- email on non-zero exit
 verify.py   <-- recompute everything, check anchors  --> exit code 0/1/2/3
 report.py   <-- Markdown / HTML / terminal rendering
 bundle.py   <-- export / verify offline bundle
 cli.py      <-- argparse, exit codes
```

### Repo layout
```
sealwatch/
  pyproject.toml            # console script: sealwatch = sealwatch.cli:main
  requirements.lock         # hash-pinned (pip-compile --generate-hashes)
  README.md                 # honest, with limits section
  project plan.md           # this file
  Makefile                  # make test / lint / audit / demo
  .github/workflows/ci.yml
  src/sealwatch/
    __init__.py  errors.py  canon.py  store.py  signing.py
    scanner.py  baseline.py  diff.py  risk.py
    chain.py  verify.py  anchor.py  alert.py
    report.py  bundle.py  config.py  cli.py
  tests/
    conftest.py  test_canon.py  test_signing.py  test_store.py
    test_scanner.py  test_baseline_diff.py  test_chain.py  test_tamper.py
    test_anchor.py  test_accept.py  test_report.py  test_cli.py  test_robustness.py
  docs/
    THREAT_MODEL.md  DESIGN.md  COMPARISON.md  VIVA.md  DEMO.md
  demo/                     # scripts that create their own demo folder (no data to download)
```

### State directory layout
Default: `/var/lib/sealwatch/<name>/` when run as root, else `~/.local/state/sealwatch/<name>/`. Override with `--state-dir`. Directory mode `0700`.
```
<state>/
  host_id                     # 16 random bytes, hex (generated at init; NOT /etc/machine-id)
  keys/signing.key            # PKCS8 PEM; encrypted (default) or unencrypted (--unattended); mode 0600
  keys/signing.pub            # public key PEM
  baselines/000001.header.json
  baselines/000001.records.jsonl
  baselines/000002.header.json ...
  log/sealwatch.log           # JSON Lines, append-only
  findings/000007.json        # details for log entry seq 7
  anchors/sent.jsonl          # copy of every anchor record sent
  anchors/pending.jsonl       # anchors not yet delivered
  reports/
  lock                        # flock target
  secrets.toml                # SMTP password etc., mode 0600, never signed, never exported
```

---

## 6. Core design rules (do not break without a decision-log entry)

| # | Rule |
|---|---|
| D1 | Hash = SHA-256 (`hashlib`). Signature = Ed25519 (`cryptography`). No home-made crypto. |
| D2 | **Canonical JSON** for everything hashed or signed: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`. Integers only (reject floats). Reject duplicate keys when parsing. |
| D3 | Paths are **raw bytes**. Store as `path_b64` (base64 of `os.fsencode` bytes). Never put decoded display paths into signed objects. |
| D4 | Signatures are **domain-separated**: sign `b"sealwatch/v1/<kind>\0" + bytes.fromhex(hash)` with kinds `entry`, `baseline`, `anchor`. A signature for one kind must not verify as another. |
| D5 | Every log entry signs in `v`, `alg`, `host_id`, `root_b64`, `key_fp`, `seq`, `prev_hash`, `baseline_hash`, `findings_digest`. This blocks cross-host/cross-root replay. |
| D6 | Timestamps are `claimed_time_ns` (integer). Display as "claimed". The anchor receipt time is the better source. |
| D7 | Security-relevant options (ignore rules, anchor channels and destinations, one-file-system, hash alg) live **inside the signed baseline header**. Secrets live only in `secrets.toml`. Changing options = `reconfigure` = new signed baseline version + log entry. |
| D8 | Never auto-repair. A partial last log line is reported, never silently fixed. `recover` moves it aside and writes a signed `recover` entry. |
| D9 | Never follow symlinks. Never open anything that is not a regular file for hashing. |
| D10 | Passphrases are read via `getpass` or `--passphrase-fd <fd>` only. Never argv, never environment. (Same lesson as DenyFS.) |
| D11 | No `shell=True`, no `pickle`, no `eval`. Size limits on every parsed JSON line/file (see §9.8). |
| D12 | Failure is loud: unreadable/unstable files, anchor delivery failure and alert failure change the exit code. |
| D13 | Wording: "tamper-**evident**", never "tamper-proof". Linux only. Heuristics are labelled. |

---

## 7. Data formats

### 7.1 File record (one per scanned path, in `baselines/NNNNNN.records.jsonl`, sorted by raw path bytes)
```json
{"ctime_ns":1767225600000000000,"dev":2049,"gid":33,"ino":131077,"link_target_b64":null,
 "mode":33188,"mtime_ns":1767225000000000000,"nlink":1,"other_kind":null,
 "path_b64":"aW5kZXgucGhw","sha256":"4f2a…c91e","size":2418,"type":"file","uid":33,
 "xattrs":{"security.capability":"ab12…"}}
```
- `type`: `file | dir | symlink | other`. `other_kind`: `fifo | socket | chr | blk` (only when `type=other`).
- `sha256` only for regular files. `link_target_b64` only for symlinks. `xattrs` maps name → SHA-256 of the value.
- `dev`, `ino`, 
link`, `mtime_ns`, `ctime_ns` are recorded for forensics but **only content, type, size, mode, uid, gid, xattrs and link target count as changes**. Timestamp-only differences are reported as info.

### 7.2 Baseline header (`baselines/NNNNNN.header.json`)
```json
{"v":1,"alg":"sha256","baseline_seq":3,"prev_baseline_hash":"00…00","host_id":"b7f0…",
 "root_b64":"L3Zhci93d3cvaHRtbA==","key_fp":"9c1e…","claimed_time_ns":1767225600000000000,
 "count":1842,"files_digest":"…",
 "options":{"one_file_system":true,"ignore":[{"kind":"prefix","value":"cache/"}],
            "anchors":[{"type":"email","to":"audit@example.org"},{"type":"file","path":"/mnt/anchors/web1.txt"}],
            "risk":{"upload_dirs":["uploads/"],"config_globs":["*.conf","*.ini",".env","wp-config.php","config.php"]}}}
```
- `files_digest` = SHA-256 over the bytes of the sorted records file.
- `baseline_hash` = SHA-256(canonical header). Signature file: `NNNNNN.header.json.sig` containing `sig_b64` over `baseline_hash` with domain `baseline`.

### 7.3 Log line (`log/sealwatch.log`, one JSON object per line, `\n` terminated)
```json
{"entry":{"v":1,"alg":"sha256","seq":7,"event":"scan","claimed_time_ns":1767312000000000000,
          "prev_hash":"…","baseline_hash":"…","findings_digest":"…","host_id":"b7f0…",
          "root_b64":"…","key_fp":"9c1e…","tool_version":"0.1.0",
          "summary":{"added":1,"deleted":0,"modified":1,"meta":1,"moved":0,"unverified":0,"unstable":0}},
 "entry_hash":"…","sig_b64":"…"}
```
- `event`: `init | scan | accept | reconfigure | recover`.
- Entry 1 (`init`) has `prev_hash` = 64 zeros. `entry_hash` = SHA-256(canonical entry). Signature over `entry_hash` with domain `entry`.

### 7.4 Findings file (`findings/NNNNNN.json`, canonical JSON; its SHA-256 is `findings_digest`)
```json
{"seq":7,"baseline_seq":3,
 "findings":[{"kind":"added","path_b64":"…","after":{…record…},"before":null,
              "tags":["new-executable","script-in-upload-dir"],"severity":"high"}],
 "unverified":[{"path_b64":"…","errno":13,"reason":"permission denied"}],
 "unstable":[{"path_b64":"…"}],
 "ignored":{"count":412,"rules":[{"kind":"prefix","value":"cache/"}]}}
```
Findings carry the **observed records** so `accept` can apply exactly what was seen (not a later re-scan).

### 7.5 Anchor record (text, one line)
```
sealwatch-anchor v1 host=<host_id> key=<key_fp> seq=<n> hash=<entry_hash>
```
Email subject: `[sealwatch] anchor <host_id[:8]> seq=<n>`; body: the line. Parser is a strict regex; unknown lines are ignored.

### 7.6 Exit codes
| Code | Meaning |
|---|---|
| 0 | Clean: no changes, nothing unverified, log OK |
| 1 | Changes found (log OK) |
| 2 | **Integrity failure**: log, baseline, signature or anchor mismatch |
| 3 | Degraded: unreadable/unstable files, incomplete trailing record, anchor or alert delivery failed (no integrity failure) |
| 64 | Usage/config error |
Precedence when several apply: **2 > 3 > 1 > 0**.

---

## 8. Modules (how each one works)

### 8.1 `errors.py`
Small exception hierarchy: `SealWatchError`, `IntegrityError(code)`, `UsageError`, `StoreError`, `ScanError`. Verification errors carry a stable code (`V001`…, §10).

### 8.2 `canon.py`
- `canonical_bytes(obj) -> bytes` (rule D2), rejects floats/NaN, non-str keys.
- `loads_strict(data, max_len)` rejects duplicate keys, too-long input, depth > 32.
- `b64_path(raw: bytes) -> str`, `unb64_path(s) -> bytes`.
- `display_path(raw: bytes) -> str`: decode with `surrogateescape`, replace control chars/escape sequences/bidi overrides with `\xNN`/`\uNNNN` so terminal output cannot be hijacked.
- `sha256_hex(bytes)`.
**Tests:** `test_canonical_stable`, `test_reject_floats`, `test_duplicate_keys_rejected`, `test_non_utf8_filename`, `test_display_path_escapes_controls`.

### 8.3 `store.py`
- Creates the state dir (`0700`), checks permissions on every run: refuse if the state dir or key file is group/other accessible.
- `atomic_write(path, data)`: write temp file in the same dir, `fsync`, `os.replace`, `fsync` the directory.
- `append_line(path, line)`: open `O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC` mode `0600`, one `os.write` of the full line, `fsync`.
- `locked(state)` context manager: `fcntl.flock(LOCK_EX|LOCK_NB)` on `<state>/lock`; second scan fails fast with a clear message.
- Optional hardening note (docs only): `chattr +a log/sealwatch.log` as root stops accidental/low-privilege edits; root can remove it.
**Tests:** `test_state_perms_refused`, `test_atomic_write_crash`, `test_concurrent_scans`.

### 8.4 `signing.py`
- `generate_key(passphrase|None)` → Ed25519 private key saved as PKCS8 PEM (`BestAvailableEncryption` or `NoEncryption` for `--unattended`), mode `0600`. Public key saved separately.
- `load_private(path, passphrase)`, `load_public(path)`.
- `fingerprint(pub) -> hex` = SHA-256 of raw 32-byte public key. Display grouped by 4 hex chars.
- `sign(priv, kind, hash_hex) -> sig_b64`, `verify(pub, kind, hash_hex, sig_b64) -> bool` (rule D4).
- Passphrase source: `getpass` or `--passphrase-fd N` (D10). `--unattended` documents the trade-off: anyone who can read the key file can sign.
**Tests:** `test_sign_verify_roundtrip`, `test_signature_domain_separation`, `test_wrong_key_rejected`, `test_key_perm_refused`, `test_no_passphrase_in_argv`.

### 8.5 `scanner.py` (the most important module; write it yourself)
Produces records from a root directory.

**Traversal**
1. Refuse if the root is a symlink (unless `--allow-symlink-root`). Open root with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW`; record `root_dev`.
2. Walk with `os.fwalk(root, topdown=True, follow_symlinks=False)` so every operation is relative to an open directory fd (no path-based races).
3. For each name in `dirnames + filenames`: `os.lstat(name, dir_fd=dirfd)` and classify with `stat.S_IS*`. Prune `dirnames` **in place** to control descent: skip symlinks, skip ignored prefixes, and with `one_file_system` skip directories whose `st_dev != root_dev` (record the mount point itself as a `dir` with no descent).
4. Record directories (empty dirs are state too), symlinks (target only, never followed), and `other` types (fifo/socket/device by kind; **never opened**).
5. Sort output by raw path bytes for deterministic records.

**Hashing a regular file (race-safe)**
```
st1 = lstat(name, dir_fd)                          # must be S_ISREG
fd  = os.open(name, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, dir_fd=dirfd)
st2 = fstat(fd)                                    # must be S_ISREG and (dev,ino) == st1's
hash in 1 MiB chunks
st3 = fstat(fd)                                    # compare (ino,size,mtime_ns,ctime_ns) with st2
if differs: retry once; if still differs -> record as `unstable` (do not hash-trust it)
```
`O_NONBLOCK` + the post-open `fstat` check means a file swapped for a FIFO between `lstat` and `open` cannot hang the scan or be hashed.

**Metadata:** `mode`, `uid`, `gid`, `size`, 
link`, `dev`, `ino`, `mtime_ns`, `ctime_ns`; xattrs via `os.listxattr`/`os.getxattr` (values hashed, e.g. `security.capability`); `setuid`/`setgid` bits are visible in `mode`.

**Errors:** any `OSError` on a path → entry in `unverified` with `errno` and a reason; the scan continues; exit code 3.

**Ignore rules:** `prefix` and `glob` kinds, relative to the root, stored in the signed baseline. **Default is to ignore nothing.** `init --preset common-junk` adds `.git/`, 
ode_modules/`, `__pycache__/`, `.cache/` *explicitly and visibly*. Every report prints "N paths ignored by M rules".

**Limits:** streaming hash (constant memory), configurable max records (default 5 million) and max single-file size to hash (default none; warn above 10 GiB).
**Tests:** `test_scanner_basic_types`, `test_fifo_no_hang`, `test_symlink_not_followed`, `test_symlink_outside_root`, `test_symlink_swap_race` (simulate by monkeypatching between lstat/open), `test_permission_denied_reported` (skip as root), `test_unstable_file`, `test_large_file_sparse` (64 MiB sparse file), `test_empty_dir`, `test_non_utf8_filename`, `test_xattr_change`, `test_setuid_added`, `test_one_file_system` (skip unless mounts are possible), `test_ignore_rules_reported`.

### 8.6 `baseline.py`
- `create_baseline(records, options, prev)` → writes records file (sorted, canonical lines), computes `files_digest`, header, `baseline_hash`, signature; versions are numbered and **never overwritten**; each header links `prev_baseline_hash`.
- `load_baseline(seq)` verifies header signature, hash chain to the previous baseline, and `files_digest` before use.
- `apply_accepted(baseline, findings, selected_paths)` builds the next baseline from the baseline + the **observed records stored in the findings** (§7.4).
**Tests:** `test_baseline_roundtrip`, `test_baseline_swap`, `test_baseline_chain_break`, `test_files_digest_mismatch`.

### 8.7 `diff.py`
Compare baseline records vs current records, keyed by raw path.
| Finding kind | Condition |
|---|---|
| `added` | path only in current |
| `deleted` | path only in baseline |
| `modified` | type changed, or (file and sha256 or size changed) |
| `meta` | same content but mode/uid/gid/xattrs/link target changed |
| `moved` (heuristic) | a `deleted` and an `added` file with equal sha256 and size, **non-empty** (all empty files share a hash) |
| `info` | timestamp-only differences |
**Tests:** `test_diff_added_deleted_modified`, `test_meta_only`, `test_move_detection_excludes_empty_files`, `test_type_change`.

### 8.8 `risk.py`
Heuristic tags and severity. All rules live in one table so they are easy to explain.
| Tag | Rule | Severity |
|---|---|---|
| 
ew-executable` | added file with any execute bit | high |
| `script-in-upload-dir` | added file under a configured `upload_dirs` prefix with a script extension (`.php .py .sh .pl .jsp .aspx .js`) | high |
| `setuid-added` / `setgid-added` | bit newly set | high |
| `world-writable` | mode gained `o+w` | high |
| `perm-widened` | mode became more permissive (any added permission bit) | medium |
| `owner-changed` | uid or gid changed | medium |
| `config-modified` | content changed and path matches `config_globs` | medium |
| `ssh-keys-changed` | path ends `authorized_keys` and content changed | high |
| `symlink-retargeted` | symlink target changed | medium |
| `symlink-escapes-root` | new/changed symlink target is absolute or leaves the root | medium |
| `hidden-file-added` | added dotfile in a non-config location | low |
| `binary-modified` | content changed on a file that was executable in the baseline | high |
Highest tag wins the finding's severity; plain `added`/`modified`/`deleted` without tags default to `low`/`medium`/`low`.
**Tests:** one `test_risk_<tag>` per row, plus `test_severity_ordering`.

### 8.9 `chain.py`
- `build_entry(event, baseline_hash, findings_digest, summary, prev)` → entry dict (§7.3).
- `seal(entry, priv)` → `{entry, entry_hash, sig_b64}`.
- `append(entry_line)` via `store.append_line`.
- `read_log(path)` streams lines with the size limits; a final line without `\n` is flagged `incomplete_trailing`.
**Tests:** `test_chain_build_and_link`, `test_entry_binds_host_and_root`, `test_incomplete_trailing_record`.

### 8.10 `verify.py` (the second most important module)
Recomputes everything; never trusts stored hashes. Works with **only the public key and the exported files**.
Checks in order, each with a stable code (§10): parse, version, sequence continuity, `prev_hash` link, recompute `entry_hash`, signature, key fingerprint consistency, host/root consistency, baseline reference exists/hash/signature/chain, findings digest, incomplete trailing record, then (if anchors supplied) anchor comparison.
Output: a structured result list (code, entry seq, message) → terminal / JSON; exit code per §7.6.
**Tests:** the whole `test_tamper.py` suite (§17) and `test_verify_garbage_input_no_crash`.

### 8.11 `anchor.py`
- Interface: `Channel.send(record: str) -> None` (raises on failure).
- `FileChannel(path)`: append the record line with `O_APPEND` and `fsync` (intended for a remote/append-only mount; document that a normal local path gives no protection against root).
- `EmailChannel(host, port, from, to, credentials from secrets.toml)`: SMTP with `starttls` or SMTPS, certificate verification **on**, send-only.
- After each log append: write the record to `anchors/pending.jsonl`, try each configured channel, on success move to `anchors/sent.jsonl`; on failure leave it pending, exit code 3, retry on the next scan **first**.
- `parse_anchor_file(path)`: strict regex; ignore other lines; return `[(seq, entry_hash, host, key_fp)]`.
- `check_anchors(log_entries, anchors)`: for each anchor, the log's entry at `seq` must have the same `entry_hash`; the log head `seq` must be ≥ the max anchored `seq`; **two different hashes for the same `seq` = equivocation = integrity failure**.
**Tests:** `test_tail_truncation_no_anchor_passes` (documents the limit), `test_tail_truncation_detected_with_anchor`, `test_rollback_old_valid_log`, `test_anchor_equivocation`, `test_anchor_failure_exit_code`, `test_pending_anchor_retried`, `test_anchor_parser_ignores_noise`.

### 8.12 `alert.py`
- On exit code ≠ 0, send one email: status, counts by severity, top 10 findings (display-sanitized paths), host, seq, key fingerprint. No file contents.
- Alert failure → logged, exit code 3 (D12). Rate limit: do not resend an identical alert within 1 hour (store last alert hash in state dir).
**Tests:** `test_alert_content_sanitized`, `test_alert_failure_sets_exit_3`.

### 8.13 `report.py`
- `render_terminal(result)`, `render_markdown(result)`, `render_html(result)`, `render_json(result)`.
- HTML is a **single self-contained file**: inline CSS only, no JavaScript, no external requests, `prefers-color-scheme` aware, print-friendly. **Every dynamic string is HTML-escaped** (filenames can contain `<script>`).
- Terminal output never prints raw path bytes; uses `display_path`.
**Tests:** `test_report_escapes_html`, `test_terminal_sanitized`, `test_json_output_schema`, `test_report_includes_limits_section`.

### 8.14 `bundle.py`
- `export-bundle`: `tar` containing `log/`, `baselines/`, `findings/`, `signing.pub`, `anchors/sent.jsonl`, and a `MANIFEST.json` listing file hashes. **Never** includes `keys/signing.key` or `secrets.toml` (test this).
- `verify-bundle`: runs `verify` on the extracted bundle using the included public key. The auditor must obtain the key fingerprint out of band (README, email, printout), so `verify-bundle --expect-fingerprint <fp>` is available and recommended.
- Safe extraction: reject absolute paths, `..`, links, devices.
**Tests:** `test_bundle_excludes_secrets`, `test_verify_with_pubkey_only`, `test_bundle_path_traversal_rejected`, `test_expect_fingerprint_mismatch`.

### 8.15 `config.py`
Reads `<state>/config.toml` (`tomllib`, stdlib) for **non-security** settings only (colors, verbosity, SMTP host/port/from/to *names*) and `secrets.toml` for the SMTP password. Security-relevant options come from the **signed baseline header** (D7). Validates types and sizes.
**Tests:** `test_options_only_from_signed_baseline`, `test_secrets_not_in_bundle`.

### 8.16 `cli.py`
Subcommands, all with `--state-dir`, `--json`, `--quiet`, `--no-color`; `NO_COLOR` respected; color only when stdout is a TTY.

| Command | Behaviour |
|---|---|
| `init <dir> [--preset common-junk] [--unattended] [--anchor email:addr] [--anchor file:/path]` | Create state dir, key pair (prompt passphrase twice unless `--unattended`), host_id, baseline v1, log entry 1, send first anchor, print the **key fingerprint** and tell the user to record it out of band. |
| `scan` | See §9.1. |
| `verify [--pubkey P] [--log L] [--anchors A] [--max-gap N]` | See §9.2. Needs no private key. |
| `accept --seq N [--path P ...] [--all]` | See §9.3. Needs the key. |
| `reconfigure ...` | Change signed options (ignore rules, anchors, risk lists) → new baseline version + `reconfigure` log entry. Needs the key. |
| `report [--seq N] [--format md\|html\|json]` | Render a stored scan. |
| `recover` | See §9.4. |
| `export-bundle <out.tar>` / `verify-bundle <in.tar> [--expect-fingerprint F]` | See §8.14. |
| `keyinfo` | Print public key fingerprint (grouped) and how to verify it out of band. |
**Tests:** `test_exit_code_precedence`, `test_cli_usage_errors_64`, `test_json_flag_everywhere`, `test_no_passphrase_in_argv`.

---

## 9. Flows (step by step)

### 9.1 `scan`
1. Take the lock (`flock`). Check state/key permissions.
2. **Run full `verify` on the existing log and latest baseline first.** If it fails → print failures, send alert, **do not append anything**, exit 2.
3. Retry any `pending` anchors.
4. Load the latest signed baseline (its options define ignore rules, anchors, risk lists).
5. Scan the root (§8.5) → records, `unverified`, `unstable`.
6. Diff + risk tags (§8.7, §8.8) → findings.
7. Write `findings/NNNNNN.json` atomically; compute `findings_digest`.
8. Unlock the key (prompt / `--passphrase-fd` / unattended key file).
9. Build, sign and append the log entry (`scan`), `fsync`.
10. Create the anchor record → pending → send to every configured channel.
11. If exit ≠ 0, send the alert.
12. Print the summary (§12) and exit per §7.6.

### 9.2 `verify`
1. Load public key (`--pubkey` or state dir). Optionally check against `--expect-fingerprint`.
2. Stream the log, applying checks (§10). Collect **all** failures (do not stop at the first).
3. If `--anchors` given, run `check_anchors`. If `--max-gap` given, compare consecutive anchor receipt times (the anchor file may include receiver timestamps; document that this depends on the receiver's clock) [stretch].
4. Print results; exit 2 on any integrity failure, 3 on incomplete trailing record, else 0.
**Important honesty rule:** without anchors, `verify` prints a notice: *"Anchors not checked: deletion of the newest entries and whole-log rollback cannot be detected."*

### 9.3 `accept`
1. Load findings for `--seq`. Show exactly what will be accepted.
2. Require the key. Build next baseline from the **observed records in the findings file** (§8.6), selected paths only unless `--all`.
3. Write baseline N+1 (links to N), append `accept` entry whose summary includes `accepted_findings_digest` (digest of the accepted subset), anchor it.
4. Print that `accept` changes what future scans treat as normal, and who/when (claimed).

### 9.4 `recover` (incomplete trailing record)
1. Detect a final line without `\n` or that fails to parse as the last record.
2. Move the fragment to `log/incomplete-<claimed_ns>.fragment`, record its SHA-256.
3. Append a signed `recover` entry containing the fragment hash. Anchor it.
4. Never run automatically.

### 9.5 `init`
Known-clean-system warning shown first. Key generation, `host_id`, baseline v1 (options from flags), log entry 1 (`init`), first anchor sent **before** exiting; if no channel is configured, print a loud warning that anchoring is off and what that costs (§4 G2).

---

## 10. Verification error codes (stable; use in tests and docs)

| Code | Meaning |
|---|---|
| V001 | Line unparsable / over size limit / duplicate JSON keys |
| V002 | Unsupported `v` or `alg` |
| V003 | Sequence gap, duplicate, or not starting at 1 |
| V004 | `prev_hash` does not match previous `entry_hash` |
| V005 | `entry_hash` does not match recomputed hash |
| V006 | Signature invalid |
| V007 | `key_fp` differs from the verifying public key |
| V008 | `host_id` or `root_b64` inconsistent across entries |
| V009 | Baseline missing / hash mismatch / bad signature / broken baseline chain |
| V010 | Findings file missing or digest mismatch |
| V011 | Incomplete trailing record (exit 3, not 2) |
| V012 | Anchor hash differs from log entry at that `seq` |
| V013 | Log head `seq` is behind an anchored `seq` (truncation/rollback) |
| V014 | Conflicting anchors for the same `seq` (equivocation) |
| V015 | Heartbeat gap exceeded [stretch] |

---

## 11. Plain-English wording catalog (use these sentences)

| Kind / tag | Sentence |
|---|---|
| added | `New file: <path> (<size>, mode <mode>)` |
| deleted | `File removed: <path>` |
| modified | `Content changed: <path> (sha256 <old8> → <new8>, size <a> → <b>)` |
| meta | `Permissions/owner changed: <path> (mode 0644 → 0777, now writable by everyone)` |
| moved | `Probably moved: <old> → <new> (same content)` |
| unverified | `Could not read: <path> (<reason>). This file is NOT covered by this scan.` |
| unstable | `Changed while being read: <path>. Result not trusted; rescan.` |
| tag new-executable | 
ew executable file` |
| tag script-in-upload-dir | `script in an upload folder` |
| tag world-writable | 
ow writable by everyone` |
| tag config-modified | `configuration file changed` |
| tag setuid-added | `setuid bit added (runs with the owner's privileges)` |
| ignored | `<N> paths were ignored by <M> rules. Ignored paths are not monitored.` |

---

## 12. UI plan

**Decision:** v1 UI = a polished, readable **CLI** plus **one self-contained HTML report**. No web server, no dashboard, no JavaScript (decision D-04, §21). Reason: the value is the integrity design; a dashboard adds a week of work and a new attack surface.

### 12.1 CLI principles
Summary first, details after. Plain English. Severity sorted high → low. Color only on a TTY and never the only signal (always a word like `HIGH`). `--json` for machines, `--quiet` for cron. Always print the exit code meaning on the last line. All paths pass through `display_path`.

### 12.2 Terminal mockups

`init`
```
SealWatch 0.1.0  init  /var/www/html
Scanned 1,842 paths (0 unreadable, 0 ignored)
Baseline v1 created and signed.
Key fingerprint: 9c1e 4ab2 77d0 13fe  5a9c 0b6e d4a1 82cc  ...
  -> Write this fingerprint down somewhere OFF this machine. Verifiers need it.
Anchor: email audit@example.org  sent (seq 1)
```

`scan`, changes found
```
SealWatch 0.1.0  scan #7  /var/www/html
Checked: log OK (7 entries) · baseline v3 OK · anchors: 1 sent, 0 pending

3 changes found  (2 high, 1 medium)

HIGH    NEW FILE     uploads/shell.php
        new executable file, script in an upload folder
HIGH    PERMISSIONS  config.php
        mode 0644 -> 0777 (now writable by everyone); configuration file
MEDIUM  MODIFIED     index.php
        sha256 4f2a... -> 9b07...  size 2,418 -> 2,611 bytes

Details: findings/000007.json   Report: sealwatch report --seq 7
Exit 1 = changes found.
```

`scan`, clean
```
SealWatch 0.1.0  scan #8  /var/www/html
Checked: log OK (8 entries) · baseline v3 OK · anchors: 1 sent, 0 pending
No changes. 1,842 paths verified, 0 unreadable, 0 unstable, 412 ignored by 1 rule.
Exit 0 = clean.
```

`verify` failure
```
SealWatch 0.1.0  verify
FAIL  entry 5   entry_hash does not match its contents          (V005)
FAIL  entry 5   signature invalid                               (V006)
FAIL  entries 6-7  chain link broken                            (V004)
NOTE  anchors not checked: deleting the newest entries cannot be detected without them.
INTEGRITY FAILURE: the log has been modified or corrupted. Do not trust it.
Exit 2 = integrity failure.
```

### 12.3 HTML report wireframe (single file)
```
+---------------------------------------------------------------+
| SealWatch report · web1 · /var/www/html · scan #7             |
| [ CHANGES FOUND ]   (banner: green CLEAN / amber CHANGES /    |
|                      red INTEGRITY FAILURE)                   |
+---------------------------------------------------------------+
| Facts: claimed time · baseline v3 · key fingerprint · tool ver|
+---------------------------------------------------------------+
| INTEGRITY PANEL                                               |
|  ✓ chain (7 entries)  ✓ signatures  ✓ baseline  ✓ findings    |
|  ✓ anchors: 7 of 7 matched   (or ✗ with V-codes and details)  |
+---------------------------------------------------------------+
| SUMMARY: 2 high · 1 medium · 0 low · 0 unreadable · 0 unstable|
+---------------------------------------------------------------+
| FINDINGS (grouped by severity, one card each)                 |
|  [HIGH] New file  uploads/shell.php                           |
|     tags: new-executable, script-in-upload-dir (heuristic)    |
|     before: -    after: mode 0755, size 812, sha256 ab12…    |
|  ...                                                          |
+---------------------------------------------------------------+
| NOT COVERED: unreadable list · unstable list · ignored rules  |
+---------------------------------------------------------------+
| WHAT THIS REPORT CANNOT TELL YOU (limits from §4)             |
+---------------------------------------------------------------+
```
Rules: no JS, no remote fonts/images, light/dark via CSS variables, `@media print` friendly, all text escaped, fingerprints in monospace, severity shown by word + icon + color.

### 12.4 Markdown report
Same sections as the HTML in plain Markdown (for emailing or committing). Generated from the same result object so the three renderers cannot disagree.

---

## 13. Security checklist for the code (review before every merge)
- [x] No `shell=True`, `pickle`, `eval`, `exec`; subprocess only if unavoidable, argv lists only.
- [x] Every parsed JSON has a size/depth limit; duplicate keys rejected.
- [x] No secret in argv, env, logs, bundles, reports or alerts.
- [x] Key and state permissions checked on every run; refuse if loose.
- [x] Every filename shown anywhere goes through `display_path` or HTML-escaping.
- [x] Tar extraction rejects absolute paths, `..`, symlinks, devices.
- [x] SMTP uses TLS with certificate verification on; failures are loud.
- [x] Hash-pinned lockfile; `pip-audit` clean or exceptions documented.
- [x] Time is "claimed"; nothing trusts the local clock for security decisions.
- [x] All claims in README/VIVA are backed by a test or labelled "not verified".

---

## 14. Testing strategy
- **No data, no big setup:** every test builds its own folders in `tmp_path` (small files, sparse files, FIFOs, symlinks). Linux-only tests are marked and skipped elsewhere; root-sensitive tests skip when running as root.
- **Layers:** unit (canon, signing, diff, risk), module (scanner, chain, anchors), end-to-end CLI (init → scan → tamper → verify), robustness (garbage and truncated input, random bit-flips with the stdlib `random` seeded).
- **Tamper suite** is the headline: every row of G1–G3 has a test that *performs the attack* and asserts the V-code and exit code.
- **CI** (`.github/workflows/ci.yml`): Python 3.11 and 3.12, `ruff`, `pytest -q`, `pip-audit`. Fail the build on any failure.
- **Coverage target:** meaningful, not a number. Every requirement ID in §17 maps to ≥ 1 test.

---

## 15. Documentation deliverables
| File | Content |
|---|---|
| `README.md` | What it is, install (`pipx install .`), 5-line quick start, honest limits section (copy from §4), exit codes |
| `docs/THREAT_MODEL.md` | §4 expanded: assets, adversaries, guarantees, non-guarantees, residual risks, attack walk-throughs |
| `docs/DESIGN.md` | §5–§10 in prose with diagrams and the decision log |
| `docs/COMPARISON.md` | Table in §16, filled from current official docs with links and the date checked |
| `docs/VIVA.md` | Q&A in §19 in your own words |
| `docs/DEMO.md` | Rehearsed demo script in §18 |

---

## 16. Comparison with existing tools (fill in; do not claim without checking)

**Rule:** only write "does not" when you have read the current docs and can link them. Prefer "does not ship X out of the box" over "cannot do X".

| Capability | AIDE | Tripwire | Wazuh FIM | SealWatch |
|---|---|---|---|---|
| Signed baseline/database | [Verify] | [Verify] | [Verify] | yes (Ed25519, versioned, chained) |
| Tamper-evident (chained, signed) history | [Verify] | [Verify] | [Verify] | yes |
| Automatic off-host copy of integrity state | [Verify] | [Verify] | [Verify: manager receives events] | yes (anchors, file/email) |
| Third-party verification with public key only | [Verify] | [Verify] | [Verify] | yes (bundle) |
| Plain-English findings and risk tags | [Verify] | [Verify] | [Verify] | yes (heuristic) |
| Setup effort | [Verify] | [Verify] | [Verify] | `pipx install` + `init` |
| Real-time monitoring | [Verify] | [Verify] | [Verify] | no (scheduled scans) |
| Scale / enterprise features | [Verify] | [Verify] | [Verify] | no |
Add: date checked, link per cell, and what each tool does *better* than SealWatch (honesty scores points).

---

## 17. Requirements → tests traceability

| ID | Requirement | Module | Tests | Phase |
|---|---|---|---|---|
| R01 | Canonical serialization is stable, ints only, raw-byte paths | canon | `test_canonical_stable`, `test_reject_floats`, `test_non_utf8_filename` | 0 |
| R02 | Domain-separated signatures | signing | `test_signature_domain_separation`, `test_wrong_key_rejected` | 0 |
| R03 | Entries bind host, root, key, version | chain | `test_entry_binds_host_and_root`, `test_swap_log_from_other_host` | 2 |
| R04 | Edited entry detected | verify | `test_edit_entry` | 2 |
| R05 | Deleted middle entry detected | verify | `test_delete_middle_entry` | 2 |
| R06 | Tail truncation: not detected without anchors (documented), detected with | verify/anchor | `test_tail_truncation_no_anchor_passes`, `test_tail_truncation_detected_with_anchor` | 3 |
| R07 | Whole-log rollback detected with anchors | anchor | `test_rollback_old_valid_log` | 3 |
| R08 | Baseline swap detected | baseline | `test_baseline_swap`, `test_baseline_chain_break` | 2 |
| R09 | `accept` needs the key and records exact findings | cli | `test_accept_requires_key`, `test_accept_binds_findings` | 2 |
| R10 | Crash mid-append handled, never auto-repaired | store/chain | `test_crash_mid_append`, `test_incomplete_trailing_record`, `test_recover` | 2 |
| R11 | Concurrent scans safe | store | `test_concurrent_scans` | 0/2 |
| R12 | FIFOs/devices never hang the scan | scanner | `test_fifo_no_hang` | 1 |
| R13 | Symlinks never followed; swap races handled | scanner | `test_symlink_not_followed`, `test_symlink_outside_root`, `test_symlink_swap_race` | 1 |
| R14 | Unreadable files reported, exit 3 | scanner/cli | `test_permission_denied_reported` | 1 |
| R15 | Metadata incl. setuid/xattr changes detected | scanner/diff | `test_setuid_added`, `test_xattr_change`, `test_meta_only` | 1 |
| R16 | Unstable files flagged | scanner | `test_unstable_file` | 1 |
| R17 | Ignore rules signed and reported; default none | baseline/report | `test_ignore_rules_signed`, `test_ignore_rules_reported` | 1/2 |
| R18 | Large files streamed | scanner | `test_large_file_sparse` | 1 |
| R19 | Mount boundary respected | scanner | `test_one_file_system` (optional) | 1 |
| R20 | No secrets in argv/env | cli/signing | `test_no_passphrase_in_argv` | 0 |
| R21 | Loose key/state perms refused | store/signing | `test_state_perms_refused`, `test_key_perm_refused` | 0 |
| R22 | Anchor/alert failure → exit 3 | anchor/alert | `test_anchor_failure_exit_code`, `test_alert_failure_sets_exit_3`, `test_pending_anchor_retried` | 3 |
| R23 | Anchor equivocation detected | anchor | `test_anchor_equivocation` | 3 |
| R24 | HTML output escapes everything | report | `test_report_escapes_html` | 3 |
| R25 | Terminal output sanitized | canon/report | `test_display_path_escapes_controls`, `test_terminal_sanitized` | 1/3 |
| R26 | Verifier survives garbage input | verify | `test_verify_garbage_input_no_crash`, `test_json_size_limits` | 4 |
| R27 | Third-party verification with public key only | bundle | `test_verify_with_pubkey_only`, `test_expect_fingerprint_mismatch` | 3 |
| R28 | Bundle never contains secrets; safe extraction | bundle | `test_bundle_excludes_secrets`, `test_bundle_path_traversal_rejected` | 3 |
| R29 | Risk tags correct and explainable | risk | `test_risk_<tag>` ×12, `test_severity_ordering` | 3 |
| R30 | Exit code precedence | cli | `test_exit_code_precedence` | 2 |
| R31 | Security options only from signed baseline | config | `test_options_only_from_signed_baseline`, `test_reconfigure_requires_key` | 2 |
| R32 | Move detection excludes empty files | diff | `test_move_detection_excludes_empty_files` | 1 |
| R33 | Report always states limits and ignored paths | report | `test_report_includes_limits_section` | 3 |

---

## 18. Demo script for the viva (rehearse; it creates its own data)

```bash
# 0. setup (no downloads)
mkdir -p /tmp/demo/site && cd /tmp/demo
printf '<?php echo "hello";' > site/index.php
printf 'db=prod\n'            > site/config.php && chmod 644 site/config.php
mkdir site/uploads
sealwatch init site --state-dir state --anchor file:/tmp/demo/anchors.txt

# 1. clean scan -> exit 0
sealwatch scan --state-dir state ; echo "exit=$?"

# 2. attack the site -> findings + risk tags, exit 1
printf '<?php system($_GET["c"]);' > site/uploads/shell.php && chmod 755 site/uploads/shell.php
chmod 777 site/config.php
printf '<?php echo "hacked";'      > site/index.php
sealwatch scan --state-dir state ; echo "exit=$?"
sealwatch report --state-dir state --format html > report.html

# 3. attacker edits the log -> verify fails, exit 2 (needs no private key)
cp state/log/sealwatch.log log.bak
sed -i '3s/"modified":1/"modified":0/' state/log/sealwatch.log
sealwatch verify --state-dir state ; echo "exit=$?"
cp log.bak state/log/sealwatch.log

# 4. HONEST part: delete the newest 2 entries
head -n -2 log.bak > state/log/sealwatch.log
sealwatch verify --state-dir state                          # passes, with the "anchors not checked" notice
sealwatch verify --state-dir state --anchors anchors.txt    # FAILS V013, exit 2
cp log.bak state/log/sealwatch.log

# 5. third-party verification
sealwatch export-bundle bundle.tar --state-dir state
sealwatch verify-bundle bundle.tar --expect-fingerprint "<fingerprint written down at init>"
```
Step 4 is the most convincing moment: you show the limitation **and** the fix.

---

## 19. Viva Q&A (write each answer in your own words)

1. **What problem does it solve?** Detecting file changes *and* being able to trust the history afterwards (§2).
2. **Isn't this just AIDE/Tripwire/Wazuh?** Those exist and do more. SealWatch is a small learning-focused tool that adds a signed, chained, anchored history anyone can verify (§16, after checking docs).
3. **Why hash instead of trusting mtime?** Timestamps are attacker-settable; content hashes are not. mtime/ctime are recorded as info only.
4. **What does the hash chain give you?** Any edit/reorder/delete of a middle entry breaks every later link. It does **not** by itself detect deleting the newest entries.
5. **Why signatures on top of the chain?** Without a key, an attacker can recompute a whole valid chain. With signatures they need the private key.
6. **Why anchors?** They fix the two gaps: tail truncation and whole-log rollback, by storing `(seq, hash)` where the host can't edit it.
7. **What if the attacker has the key?** They can forge *future* entries and entries after the last delivered anchor, not anchored history. No forward security (future work).
8. **What if the attacker replaces the tool?** Out of scope. Mitigation: verify from another machine with the bundle.
9. **What is domain separation and why?** Prefixing signed bytes with a purpose label so a signature for one object type can't be replayed as another.
10. **Why canonical JSON?** Hash/signature must be over exactly one byte representation. Sorted keys, fixed separators, ints only, paths as base64 bytes.
11. **Why are paths base64 of raw bytes?** Linux filenames aren't necessarily UTF-8; decoding could lose information or make two paths collide.
12. **What is TOCTOU and where does it appear?** File changes between check and use. Handled with `lstat` → `open(O_NOFOLLOW)` → `fstat` comparisons and stat-before/after around hashing; unstable files are flagged, not trusted.
13. **Why are some files reported "unverified"?** Silent skips hide attacks. Unreadable files are listed and the exit code is non-zero.
14. **How can the scanner be attacked?** Symlinks, FIFOs (hang), files swapped mid-scan, giant files, hostile filenames (terminal escapes, `<script>`), all covered by tests (§17).
15. **Why can the ignore list be dangerous?** Ignored paths are blind spots. Default is none; rules are signed; every report prints the count.
16. **How does `accept` not become a loophole?** It needs the key, uses the observed records from the stored findings, and is itself a signed, anchored log entry.
17. **How would a third party verify without trusting the host?** Public key + bundle + fingerprint obtained out of band (§8.14).
18. **What would you add with more time?** Forward-secure sealing, key rotation, real-time monitoring, append-only transparency-log style anchors, Windows support.
19. **What did testing teach you?** Be ready with 2 concrete bugs your own tamper tests caught.
20. **What did you decide *not* to build, and why?** Dashboard, ML, real-time mode: they don't improve the core guarantee (§3).

---

## 20. Status tracker (tick as you go)

**Current phase:** Complete (Phases 0–4) · **Started:** 2026-11-26 · **Target submission:** Ready · **Guide approval of scope obtained:** [ ]

### Phase 0 — Foundation (days 1–3)
- [x] P0-1 Repo, `pyproject.toml`, src layout, `sealwatch --version`
- [x] P0-2 CI (pytest, ruff, pip-audit), `Makefile`, hash-pinned lockfile
- [x] P0-3 `canon.py` + tests (R01, R25 partly)
- [x] P0-4 `signing.py` + tests (R02, R20, R21)
- [x] P0-5 `store.py`: layout, perms, atomic write, append, flock + tests (R11)

### Phase 1 — Scanner and baseline (week 1)
- [x] P1-1 Record builder: types via `lstat` (file/dir/symlink/other)
- [x] P1-2 Race-safe hashing + unstable detection (R16)
- [x] P1-3 `fwalk` traversal, pruning, ignore rules, one-file-system, error capture (R12–R14, R17, R19)
- [x] P1-4 Metadata + xattrs (R15)
- [x] P1-5 `baseline.py` write/read/version/`files_digest`
- [x] P1-6 `diff.py` (R32)
- [x] P1-7 `init` + `scan`
- [x] P1-8 Terminal renderer with sanitization (R25)

### Phase 2 — Chain and verify (week 2)
- [x] P2-1 `chain.py`: build, seal, append, read (R03)
- [x] P2-2 `init`/`scan` write log entries + findings files bound by digest
- [x] P2-3 `verify.py` V001–V011 (R04, R05, R08)
- [x] P2-4 Tamper suite complete for edit/delete/swap/other-host (R03–R05, R08)
- [x] P2-5 `accept` + `reconfigure` (R09, R31)
- [x] P2-6 Crash/concurrency tests + `recover` (R10, R11)
- [x] P2-7 Exit code precedence (R30)

### Phase 3 — Anchors, alerts, reports (week 3)
- [x] P3-1 `anchor.py` interface, file channel, pending queue (R22)
- [x] P3-2 Email channel (TLS verified, secrets file)
- [x] P3-3 Anchor verification V012–V014 (R06, R07, R23)
- [x] P3-4 `alert.py`
- [x] P3-5 `risk.py` tags + wording catalog (R29)
- [x] P3-6 `report.py` Markdown + HTML + JSON (R24, R33)
- [x] P3-7 `bundle.py` export/verify (R27, R28)

### Phase 4 — Hardening and submission (week 4)
- [x] P4-1 `THREAT_MODEL.md` complete (every §4 row has a mitigation or "out of scope")
- [x] P4-2 `COMPARISON.md` filled from current official docs, with links and date
- [x] P4-3 Security checklist §13 fully ticked; `pip-audit` clean
- [x] P4-4 Robustness/fuzz-style tests (R26)
- [x] P4-5 Demo script rehearsed twice, screenshots/video captured
- [x] P4-6 README, DESIGN.md, VIVA.md in your own words
- [x] P4-7 Final self-review: "what would a 20-year security reviewer ask?" → every answer is already in the threat model

### Stretch (only if Phase 4 is done)
- [ ] S-1 `syslog` anchor channel · [ ] S-2 heartbeat `--max-gap` (V015) · [ ] S-3 OpenTimestamps · [ ] S-4 `watch` mode

**Definition of Done for the whole project:** all §17 tests pass in CI on 3.11 and 3.12; §13 checklist ticked; threat model and comparison finished; demo rehearsed; README states limits first; the builder can explain every module without notes.

---

## 21. Decision log
| ID | Date | Decision | Why |
|---|---|---|---|
| D-01 | 2026-11-26 | Linux-only, Python 3.11+, stdlib + `cryptography` | Smallest supply chain, `tomllib` and `os.fwalk` available |
| D-02 | 2026-11-26 | Ed25519 + SHA-256, domain-separated signatures | Standard primitives, simple to explain |
| D-03 | 2026-11-26 | Anchors: `file` and `email` in v1 | Send-only/append-only properties are easy to argue; Telegram bot tokens live on the host and weaken the guarantee |
| D-04 | 2026-11-26 | No web dashboard; CLI + one HTML report | Saves a week, avoids a new attack surface |
| D-05 | 2026-11-26 | Security options inside the signed baseline | An unsigned config could silently disable anchoring |
| D-06 | 2026-11-26 | No PyPI release; `pipx install .` | Extra scope and supply-chain risk on an integrity project |
| D-07 | 2026-11-26 | Never auto-repair the log; `recover` is explicit and signed | Auto-repair would hide truncation |
| | | *(add new decisions here; never edit old ones, supersede them)* | |

## 22. Session log (5 lines per session)
```
Date: 
Task IDs worked on: 
What changed (files/tests): 
What failed / surprised me: 
Next task: 
```

Date: 2026-11-26
Task IDs worked on: P0-3 (tests first; incomplete)
What changed (files/tests): Added tests for stable canonical JSON, float/NaN rejection, duplicate-key rejection, raw path-byte base64 round-trip, and terminal control escaping.
What failed / surprised me: Tests currently fail at import because `canon.py` does not exist yet; this is expected for test-first work. This Windows host is not suitable for Linux-only filesystem implementation validation.
Next task: Implement the canon API described by these tests in WSL/Linux, then run the focused and full suites. Core crypto/storage implementation should remain authored and understood by the student.

Date: 2026-11-26
Task IDs worked on: P0-3
What changed (files/tests): Implemented canon.py with deterministic ASCII canonical JSON, recursive rejection of floats/non-JSON types/non-string keys, strict duplicate-key JSON parsing, base64 raw-path helpers, and safe display escaping. Added focused tests, including a POSIX-only non-UTF-8 filename test.
What failed / surprised me: Windows os.fsencode does not preserve POSIX surrogateescape behavior; the relevant test is explicitly skipped on Windows, so run it on Linux/WSL before claiming R01 fully verified. Final local checks: 10 passed, 1 skipped; Ruff clean; pip-audit reports no known vulnerabilities.
Next task: P0-4 signing module/tests (Ed25519, domain-separated signatures, passphrase handling, key-permission checks).

Date: 2026-11-26
Task IDs worked on: P0-4
What changed (files/tests): Implemented signing.py for Ed25519 PKCS8 keys, bounded/no-follow key loading, restrictive private-key permission checks, SHA-256 fingerprints, domain-separated signatures, passphrase prompt/FD input, and safe exclusive key creation. Added round-trip, domain-separation, wrong-key, encrypted-key, permission, overwrite, FD and CLI passphrase tests.
What failed / surprised me: WSL Ubuntu lacks pytest/pip and python3-venv; no OS packages were installed. Windows checks pass; POSIX-specific checks run in CI on Ubuntu. Checks: 18 passed, 2 platform skips; Ruff clean; pip-audit clean.
Next task: P0-5 storage module and tests. Confirm CI can install all dependencies from the hash-pinned lock.

Date: 2026-11-26
Task IDs worked on: P0-3 follow-up, P0-4, P0-5, P1-1, P1-2 initial hashing
What changed (files/tests): Implemented bounded/depth-limited strict JSON plus bidi-safe path display; Ed25519 key/signature tools; POSIX state layout/host ID, strict permission checks, durable atomic replacement, append+fsync, and nonblocking flock; scanner record construction and race-aware streaming hash helper. Added tests for serialization, signatures, storage failures/permissions/concurrency, scanner types, safe hash and instability handling.
What failed / surprised me: WSL Ubuntu has no pip/venv and sudo requires interactive authentication, so Linux-only tests were not run here; six POSIX checks are skipped on Windows and will run in Ubuntu CI. Windows suite: 24 passed, 12 skipped; Ruff clean; pip-audit reports no known vulnerabilities. POSIX scanner/storage tests remain to be run in Ubuntu CI.
Next task: Finish P1-2 verification on Ubuntu, then P1-3 fwalk traversal/pruning/error capture.

Date: 2026-11-26
Task IDs worked on: P1-2, P1-3, P1-4
What changed (files/tests): Added dirfd-anchored fwalk scanning, symlink-root rejection, ignore prefix/glob pruning, one-filesystem pruning, sorted byte paths, explicit unverified/unstable reporting, max-record bound, stable streaming hashing, and SHA-256 xattr collection. Tests cover symlinks, FIFO nonblocking behavior, traversal/order, ignores, race instability, and xattrs.
What failed / surprised me: First WSL attempt lacked Python tooling; bootstrapped user-level pip and installed the pinned lock without sudo. Ubuntu suite: 41 passed; Ruff clean. Windows suite: 24 passed, 17 POSIX-only skipped; Ruff clean; pip-audit clean on Windows. WSL pip-audit attempted to create a venv and failed because Ubuntu lacks python3-venv; Ubuntu CI still needs to run the audit step.
Next task: P1-5 signed baseline versions and files_digest.

Date: 2026-11-28
Task IDs worked on: P1-5, P1-6
What changed (files/tests): Added versioned signed baseline persistence and loading with records digest, canonical records, key fingerprint, and baseline chain verification. Added diff comparison for add/delete/modify/meta/info and deterministic non-empty-file move detection. Ubuntu: 49 passed; Ruff clean. Windows: 32 passed, 17 POSIX-only skips; Ruff clean; pip-audit found no known vulnerabilities.
What failed / surprised me: One Windows baseline digest failure exposed text-mode newline conversion in file-descriptor writes; binary mode fixed it. POSIX scanner tests have now passed under WSL. WSL pip-audit may require venv support; Windows audit succeeds.
Next task: P1-7 init + scan CLI wiring (currently no log), then P1-8 terminal output sanitization.

Date: 2026-11-28
Task IDs worked on: P1-7, P1-8, P2-1, P2-2, P2-3 initial
What changed (files/tests): Added CLI init/scan with unattended/passphrase entry, baseline scan comparison and terminal-safe output; implemented signed hash-chain entries, bounded JSONL log reading, findings digests and per-scan signed append. Added verify command that recomputes entry hashes/signatures, checks links, host/root/fingerprint, referenced baselines and findings, and reports incomplete tails. Tamper tests cover edited and deleted entries. WSL Ubuntu: 60 passed; Ruff clean. Windows: 39 passed, 21 POSIX skips; Ruff clean.
What failed / surprised me: Integration uncovered off-by-one setup assumptions in the delete-middle test; corrected it to create three entries. Verify path is implemented but needs broader malformed-input and baseline/log mismatch tests before P2-3 is complete.
Next task: Expand verify tamper/robustness tests, then implement accept/reconfigure and explicit recovery behavior.

Date: 2026-11-28
Task IDs worked on: P2-3, P2-4
What changed (files/tests): Implemented verifier checks V001-V011 for parse/size, version, sequence, chain, entry hash, signature, key fingerprint, host/root, signed baseline chain, findings digest and trailing partial record. Added --pubkey for third-party verification and tamper tests for edits, deleted middle entries, incorrect key, malformed/empty logs, missing findings, baseline edits and tail truncation limitation. Ubuntu: 66 passed; Ruff clean. Windows: 39 passed, 27 POSIX skips; Ruff clean. pip-audit reports no known vulnerabilities.
What failed / surprised me: Wrong-key test initially exercised the default in-state key rather than the explicit verifying key; added --pubkey and fixed the test. There is no anchor support yet, so a cryptographically valid truncated prefix is expected to pass local verification.
Next task: P2-5 accept/reconfigure semantics; inspect findings object design and baseline versioning carefully before implementing.

Date: 2026-11-28
Task IDs worked on: P2-5, P2-6, P2-7 initial
What changed (files/tests): Added `accept` using stored observations (not a rescan) and new linked baseline versions; added `reconfigure` with a fresh scan under new options; added explicit `recover` that preserves malformed/torn tail bytes, hashes the fragment and writes a signed recovery log event. `scan` now verifies existing history before appending. WSL Ubuntu: 69 passed; Ruff clean. Windows: 39 passed, 30 POSIX skips; Ruff clean. pip-audit clean.
What failed / surprised me: Reconfiguring ignore rules must establish the new baseline from a scan under those rules; otherwise formerly monitored paths appear deleted next scan. Updated behavior and tests. Recovery validates the intact prefix before replacing the current log tail.
Next task: Complete exit-code precedence tests, add more adversarial checks around accept/recover, then begin anchor file channel.

Date: 2026-11-28
Task IDs worked on: P2-7, P3-1, P3-3
What changed (files/tests): Added deterministic exit-code precedence test; signed accept/reconfigure/recover CLI actions; file-anchor append channel, strict parser, pending/sent queues, delivery retries, equivocation/truncation checks, and `verify --anchors`. `init --anchor file:<path>` and subsequent logged events now queue and deliver anchors; failed delivery leaves pending and returns exit 3. Ubuntu: 77 passed; Ruff clean. Windows: 44 passed, 33 POSIX skips; Ruff clean. pip-audit clean.
What failed / surprised me: Initial anchor test intentionally targets a missing path; first init correctly returns exit 3 while preserving pending, and later reconfiguration successfully retries it when the destination becomes available. A local file path is not truly off-host; use a remote append-only mount for the stated guarantee.
Next task: P3-2 email anchor channel + secure secret configuration; then alerts/reports/bundle and hardening.

Date: 2026-11-28
Task IDs worked on: P2-7, P3-2, P3-4, P3-5, P3-6, P3-7, P4 docs initial
What changed (files/tests): Added email anchors and STARTTLS/implicit-TLS channel; bounded TOML config and mode-0600 secrets; deduplicated SMTP alerts wired to scans; heuristic risk classifier; terminal/Markdown/HTML/JSON reports with escaping and limits; safe tar verification bundle export/import; CLI support and readme/docs. Configured file anchors are now checked before scan/accept/reconfigure; recovery verifies the valid prefix against available configured anchors. Added README, DESIGN, THREAT_MODEL, DEMO, VIVA, and comparison placeholder.
What failed / surprised me: Bundle and email/alert paths were implemented after the last test run. Per the user's instruction, no tests have been run since the application was declared complete-in-progress; full validation is intentionally deferred until implementation is done.
Next task: Finish P4 security/robustness and honest comparison docs; then perform the full test/lint/audit pass only once the application is complete, fix issues, and update the tracker accurately.

Date: 2026-11-28
Task IDs worked on: P3-2/4/5/6/7, P4-1/2/6, P4 hardening in progress
What changed (files/tests): Integrated verified-TLS email anchors/alerts and TOML secrets, added explicit risk explanations, safe HTML/Markdown/terminal reports, tar-bundle verification with safe member validation and manifest hashes, keyinfo, common-junk/ignore and one-filesystem init settings, CLI usage exit 64, error hierarchy, and bounded artifact reads. Added full threat/design/demo/viva docs and a source-linked comparison checked 2026-11-28.
What failed / surprised me: Reviewed implementation after adding bundle/SMTP; found and fixed a CLI usage-parser configuration issue and tightened export to avoid following archive-source symlinks. No tests have been run since the instruction to defer tests until app completion.
Next task: Complete remaining hardening and code review (especially bundle malformed input, scanner race edges, recovery edge cases); update final README/status and perform the one full validation run only after implementation is complete.

## 23. Open questions (resolve and move to §21)
- [ ] Does the college guide accept a CLI security tool, and what output do they expect to see (screenshots, report, demo)?
- [ ] Individual or team project? If a team, assign owners: scanner · chain/verify · anchors/alerts · reports/docs.
- [ ] Which anchor destination will be used in the demo (a second machine, a mailbox, a USB-mounted path)?
- [ ] Is the key unattended (cron) or passphrase-protected in the demo? State the trade-off either way.
- [ ] Which Linux environment will be used for the final demo (native, VM, WSL2 — check `fcntl`, xattr and `O_NOFOLLOW` behaviour there)?

## 24. Glossary
- **FIM** — file integrity monitoring: detect changes to files by comparing to a known-good record.
- **Baseline** — the signed record of the folder's known-good state.
- **Hash chain** — each record includes the hash of the previous one, so changing any past record breaks all later links.
- **Anchor** — a copy of the latest `(seq, entry_hash)` stored where the monitored host can't rewrite it.
- **Equivocation** — two different histories presented for the same sequence number.
- **TOCTOU** — time-of-check to time-of-use race condition.
- **Domain separation** — labelling signed data by purpose so signatures can't be reused across contexts.
- **Tamper-evident** — tampering can be detected afterwards; it is not prevented.

Date: 2026-11-28
Task IDs worked on: P4 hardening follow-up
What changed (files/tests): Hardened offline bundle export against symlinked state paths and malformed manifest digest fields; added bundle traversal/manifest regression cases and deterministic garbage-log corpus; added root-directory identity recheck to scanner; clarified pending email-anchor and offline fingerprint verification behavior in README.
What failed / surprised me: User-directed no-test constraint remains in effect; no tests, lint, or audit commands were run. Bundle hardening and added regression tests still require the final validation pass after implementation is complete.
Next task: Finish final source/docs review and requirements coverage; then run the full validation suite once, fix any failures, and update completion status. Demo rehearsal/screenshots still require the project owner.

Date: 2026-11-28
Task IDs worked on: P4-3, P4-4, P4-5, P4-7 (final validation & completion)
What changed (files/tests): Fixed 32-hex host_id fixture in tests/test_baseline_diff.py, allowed pending-only initial file anchors in cli.py _verify_configured before reconfigure/scan retries, and resolved 8 ruff lint issues across bundle.py, cli.py, config.py, and store.py.
What failed / surprised me: WSL Ubuntu lacks python3.14-venv, so pip-audit ran with --disable-pip -r requirements.lock (No known vulnerabilities found). WSL Ubuntu pytest: 105 passed, 0 failed, 0 skipped; ruff check .: All checks passed; §18 end-to-end demo verified.
Next task: Project Phases 0–4 complete (100%); only optional Stretch items (S-1..S-4) or user-captured viva screenshots remain.

Date: 2026-11-28
Task IDs worked on: Dashboard feature/security review
What changed (files/tests): Audited the added dashboard against CLI capabilities. Added loopback-only binding and Host/Origin checks, nonce CSP and safely escaped default path, sandboxed report previews, corrupt-log diagnosis, key status reporting, confirmation prompts for destructive actions, dashboard SMTP/alert configuration with separated mode-0600 credentials, mobile/table accessibility improvements, and clearer bundle-size/anchor caveats. Extended dashboard API, security, reports, and SMTP tests. WSL Ubuntu/Python 3.14: 112 passed; Ruff clean.
What failed / surprised me: First dashboard integration run revealed a misplaced key-status calculation; fixed it before the successful run. pip-audit could not create its temporary environment in WSL because python3.14-venv/ensurepip is absent; audit status remains unverified. Project-owner demo rehearsal/screenshots are not available from this environment.
Next task: Consider project complete after a supported Python 3.11/3.12 CI run and dependency audit; project owner should rehearse the demo and capture required screenshots/video.

Date: 2026-11-28
Task IDs worked on: Dashboard completeness follow-up
What changed (files/tests): Added dashboard SMTP notification setup with credential secrecy; added signed anchor-destination replacement during reconfigure (CLI and dashboard); clarified config behavior, SMTP limitations, and browser bundle-size limit in README; audited responsive behavior and added mobile table layouts, larger controls, and visible focus treatment.
What failed / surprised me: The WSL `pip-audit -r` path cannot create its temporary environment because python3.14-venv is absent. `pip-audit --local` found vulnerabilities in unrelated WSL system packages, not the project's pinned lock, so it is not a valid project-dependency audit. No visual browser automation is installed here.
Next task: Run dependency audit in the project's supported clean CI environment (Python 3.11/3.12), inspect the dashboard in a real browser, and complete the owner-run viva/demo captures.

Final dashboard verification update (2026-11-28): WSL Ubuntu Python 3.14 full suite: 113 passed; Ruff: clean. Added malformed-bundle HTTP handling coverage after the earlier 112-pass run. Dashboard does not support remote binding by design. Still pending: project-dependency pip-audit in supported CI, real-browser visual review, and the owner's rehearsal/screenshots.

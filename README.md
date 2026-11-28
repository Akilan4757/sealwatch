# SealWatch

SealWatch is a Linux-only file integrity monitor with a signed baseline and a signed, hash-chained local history. It is a learning-focused project, not a replacement for AIDE, Tripwire, or Wazuh.

## Limits first

- SealWatch detects changes only when a scan runs; it does not prevent changes or monitor in real time.
- Local history is tamper-evident, not tamper-proof. Deleting its newest entries is detectable only when an independent anchor is available.
- A local file anchor provides no protection from a root attacker. Use a remote append-only mount or email delivered to an independently controlled mailbox.
- Root plus the signing key can create valid future history. There is no key rotation or forward-secure signing.
- A baseline is only as clean as the system when `init` ran. A compromised scanner/kernel can hide changes.
- Timestamps are host-claimed; heuristic risk labels are guesses, not intent detection.

See [the threat model](docs/THREAT_MODEL.md) for the full guarantees and residual risks.

## Requirements

- Linux and Python 3.11 or newer.
- Runtime dependency: `cryptography`.
- Development dependencies: pytest, Ruff, pip-audit, and pip-tools.

Windows/macOS are not supported. WSL may be useful for development, but validate file permissions, xattrs, `O_NOFOLLOW`, and `flock` on the final Linux environment.

## Install from this checkout

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
```

## Quick start

```sh
mkdir -p /tmp/sealwatch-demo/site /tmp/sealwatch-demo/remote
printf 'hello\n' > /tmp/sealwatch-demo/site/index.html
sealwatch init /tmp/sealwatch-demo/site \
  --state-dir /tmp/sealwatch-demo/state \
  --anchor file:/tmp/sealwatch-demo/remote/anchors.txt
sealwatch scan --state-dir /tmp/sealwatch-demo/state
sealwatch verify --state-dir /tmp/sealwatch-demo/state \
  --anchors /tmp/sealwatch-demo/remote/anchors.txt
sealwatch report --state-dir /tmp/sealwatch-demo/state --format html
```

`init` prompts twice for a passphrase by default. For cron/demo use, `--unattended` creates an unencrypted private key file and weakens key confidentiality; protect the state directory. `--passphrase-fd N` reads a passphrase from an already-open file descriptor without exposing it in argv or the environment.

To approve reviewed findings, use `sealwatch accept --state-dir STATE --seq N --path RELATIVE_PATH` or `--all`. Acceptance updates the next signed baseline using the observation already stored in that finding; it does not perform a second scan. `reconfigure` creates a new signed baseline using new options. `recover` is explicit and preserves an incomplete tail before appending a signed recovery event.

## Email configuration

Email anchors and alerts use verified STARTTLS by default (implicit TLS is configurable). Put non-secret connection settings in `config.toml` under the state directory:

```toml
[smtp]
host = "smtp.example.org"
port = 587
from = "sealwatch@example.org"
username = "sealwatch-user"

[alerts]
to = "security@example.org"
```

If authentication is used, place the password in `<state-dir>/secrets.toml`:

```toml
[smtp]
password = "load this securely; do not commit it"
```

Protect `secrets.toml` with mode `0600`. Never include it in a verification bundle.
If an email anchor cannot be delivered (for example, SMTP is not configured yet),
SealWatch keeps it in the protected pending queue and reports an anchor failure;
the next operation retries delivery. A queued message is not proof of remote
receipt. Keep that distinction in mind when describing the guarantee.

## Commands currently implemented

`init`, `scan`, `verify`, `accept`, `reconfigure`, `recover`, `report`, `export-bundle`, `verify-bundle`, `keyinfo`, and `dashboard`. Anchors support file append and SMTP email; syslog, heartbeat, and watch mode remain out of scope/stretch work.

## Interactive dashboard

Launch the dashboard for an existing state (or without `--state-dir` to choose one in the UI):

```sh
sealwatch dashboard --state-dir /path/to/state
```

It provides initialization (`init`), scan and verification controls, findings/coverage views, log-chain timeline and baseline inspection, reviewed acceptance (`accept`) and reconfiguration (`reconfigure`), explicit recovery (`recover`), report preview/download (HTML, Markdown, JSON, terminal text), offline-bundle export/verification, and Ed25519 fingerprint display (`keyinfo`). Passphrases entered in the browser are forwarded to the CLI over an anonymous OS pipe (`os.pipe()`), never in `argv` or environment variables.

The server binds to `127.0.0.1` by default on port `8765` (configurable via `--host` and `--port`); keep it local and close it when finished. API JSON payloads are bounded to 16 MiB; use the CLI to verify larger bundles.

For offline review, run `sealwatch export-bundle review.tar --state-dir STATE`
and verify it elsewhere with
`sealwatch verify-bundle review.tar --expect-fingerprint FINGERPRINT`. Obtain the expected public-key fingerprint
through an independent channel (`sealwatch keyinfo --state-dir STATE`); otherwise
the bundle's included public key can be substituted together with the archive.

## Development

```sh
make test
make lint
make audit
```

The implementation is Linux-only and should be validated in Ubuntu/WSL before
submission. The plan and status log are maintained in [`project plan.md`](project%20plan.md).

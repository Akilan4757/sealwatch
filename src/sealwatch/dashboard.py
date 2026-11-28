"""Local interactive web dashboard utilizing all SealWatch capabilities."""

from __future__ import annotations

import base64
import contextlib
import io
import ipaddress
import json
import os
import secrets
import tarfile
import tempfile
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from sealwatch import (
    __version__,
    anchor,
    baseline,
    bundle,
    chain,
    config,
    signing,
    store,
)
from sealwatch.canon import b64_to_path, display_path, parse_json, read_bounded_file
from sealwatch.verify import VerifyResult, verify_state

MAX_API_JSON_BYTES = 16 * 1024 * 1024
_CLI_LOCK = threading.Lock()


def _run_cli(argv: list[str], *, passphrase: str | None = None) -> tuple[int, str, str]:
    """Invoke sealwatch.cli.main in-process, passing any passphrase via os.pipe()."""
    from sealwatch import cli

    args = list(argv)
    r_fd: int | None = None
    if passphrase is not None:
        encoded_passphrase = passphrase.encode("utf-8")
        if not encoded_passphrase or len(encoded_passphrase) > 4096:
            raise ValueError("passphrase must be 1 to 4096 UTF-8 bytes")
        r_fd, w_fd = os.pipe()
        try:
            os.write(w_fd, encoded_passphrase + b"\n")
        finally:
            os.close(w_fd)
        args.extend(["--passphrase-fd", str(r_fd)])
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    try:
        with _CLI_LOCK, contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            code = cli.main(args)
    finally:
        if r_fd is not None:
            os.close(r_fd)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


def _read_anchors_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    raw = read_bounded_file(path, anchor.MAX_ANCHOR_FILE_BYTES)
    items: list[dict[str, Any]] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = parse_json(line, max_len=16384)
        except ValueError:
            continue
        if isinstance(obj, dict):
            items.append(obj)
    return items


def _key_status(key_path: Path) -> str:
    try:
        pem = signing._read_limited(key_path, private=True)
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "permissions error"
    except (OSError, ValueError):
        return "unavailable or invalid"
    if pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        return "encrypted"
    if pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
        return "unencrypted"
    return "invalid key format"


def _sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    item = dict(finding)
    if isinstance(item.get("path_b64"), str):
        with contextlib.suppress(ValueError):
            item["path_display"] = display_path(b64_to_path(item["path_b64"]))
    if isinstance(item.get("from_path_b64"), str):
        with contextlib.suppress(ValueError):
            item["from_path_display"] = display_path(b64_to_path(item["from_path_b64"]))
    return item


def load_findings_payload(state_dir: Path, seq: int) -> dict[str, Any]:
    findings_path = state_dir / "findings" / f"{seq:06d}.json"
    raw = read_bounded_file(findings_path, 64 * 1024 * 1024)
    obj = parse_json(raw, max_len=64 * 1024 * 1024)
    if not isinstance(obj, dict):
        raise TypeError("findings artifact must be a JSON object")
    findings = [_sanitize_finding(f) for f in obj.get("findings", []) if isinstance(f, dict)]
    unverified = []
    for u in obj.get("unverified", []):
        if isinstance(u, dict):
            entry = dict(u)
            if isinstance(entry.get("path_b64"), str):
                with contextlib.suppress(ValueError):
                    entry["path_display"] = display_path(b64_to_path(entry["path_b64"]))
            unverified.append(entry)
    unstable = []
    for u in obj.get("unstable", []):
        if isinstance(u, dict):
            entry = dict(u)
            if isinstance(entry.get("path_b64"), str):
                with contextlib.suppress(ValueError):
                    entry["path_display"] = display_path(b64_to_path(entry["path_b64"]))
            unstable.append(entry)
    return {
        "seq": obj.get("seq"),
        "baseline_seq": obj.get("baseline_seq"),
        "findings": findings,
        "unverified": unverified,
        "unstable": unstable,
        "ignored": obj.get("ignored", {"count": 0, "rules": []}),
    }


def collect_state_snapshot(state_dir: Path) -> dict[str, Any]:
    """Collect a complete read-only snapshot of a SealWatch state directory."""
    from sealwatch import cli

    if not state_dir.exists() or not (state_dir / "keys" / "signing.pub").exists():
        return {
            "initialized": False,
            "state_dir": str(state_dir),
            "version": __version__,
        }
    store.check_permissions(state_dir)
    pub_path = state_dir / "keys" / "signing.pub"
    key_path = state_dir / "keys" / "signing.key"
    public = signing.load_public(pub_path)
    verify_res = cli._verify_configured(state_dir, public)

    baselines: list[dict[str, Any]] = []
    for header_path in sorted((state_dir / "baselines").glob("*.header.json")):
        with contextlib.suppress(OSError, ValueError):
            seq = int(header_path.name.split(".", 1)[0])
            header, _, header_hash = baseline.load_baseline(state_dir, seq, public)
            baselines.append({**header, "header_hash": header_hash})

    log_path = state_dir / "log" / "sealwatch.log"
    records: list[dict[str, Any]] = []
    incomplete_trailing = False
    log_read_error = None
    if log_path.exists():
        try:
            records, incomplete_trailing = chain.read_log(log_path)
        except (OSError, ValueError) as exc:
            # Keep the dashboard usable for diagnosis when the artifact under
            # investigation is malformed; verification already reports V001.
            log_read_error = str(exc)

    log_items = []
    for rec in records:
        entry = rec.get("entry", {})
        log_items.append(
            {
                "seq": entry.get("seq"),
                "event": entry.get("event"),
                "claimed_time_ns": entry.get("claimed_time_ns"),
                "baseline_hash": entry.get("baseline_hash"),
                "findings_digest": entry.get("findings_digest"),
                "prev_hash": entry.get("prev_hash"),
                "entry_hash": rec.get("entry_hash"),
                "sig_b64": rec.get("sig_b64"),
                "summary": entry.get("summary", {}),
            }
        )

    latest_findings: dict[str, Any] | None = None
    if log_items:
        last_seq = log_items[-1]["seq"]
        if isinstance(last_seq, int):
            with contextlib.suppress(OSError, ValueError):
                latest_findings = load_findings_payload(state_dir, last_seq)

    root_display = ""
    host_id = ""
    if baselines:
        host_id = baselines[-1].get("host_id", "")
        root_b64 = baselines[-1].get("root_b64", "")
        if isinstance(root_b64, str):
            with contextlib.suppress(ValueError):
                root_display = display_path(b64_to_path(root_b64))
    elif (state_dir / "host_id").exists():
        host_id = (state_dir / "host_id").read_text(encoding="ascii").strip()

    notification: dict[str, Any] = {}
    with contextlib.suppress(OSError, ValueError, TypeError):
        notification = _notification_summary(state_dir)
    key_status = _key_status(key_path)

    return {
        "initialized": True,
        "version": __version__,
        "state_dir": str(state_dir),
        "host_id": host_id,
        "root_display": root_display,
        "key_fp": signing.fingerprint(public),
        "grouped_fp": signing.grouped_fingerprint(public),
        "key_encrypted": key_status == "encrypted",
        "key_status": key_status,
        "verify": verify_res.to_dict(),
        "baselines": baselines,
        "log": log_items,
        "incomplete_trailing": incomplete_trailing,
        "log_read_error": log_read_error,
        "latest_findings": latest_findings,
        "anchors": {
            "sent": _read_anchors_jsonl(state_dir / "anchors" / "sent.jsonl"),
            "pending": _read_anchors_jsonl(state_dir / "anchors" / "pending.jsonl"),
        },
        "notification": notification,
        "has_secrets": (state_dir / "secrets.toml").exists(),
    }


def _render_report_payload(state_dir: Path, seq: int | None, fmt: str) -> tuple[bytes, str]:
    from sealwatch import cli

    target_seq = seq or cli._latest_seq(state_dir)
    content_types = {
        "html": "text/html; charset=utf-8",
        "md": "text/markdown; charset=utf-8",
        "json": "application/json; charset=utf-8",
        "terminal": "text/plain; charset=utf-8",
    }
    if fmt not in content_types:
        raise ValueError(f"unsupported report format: {fmt}")
    code, stdout, stderr = _run_cli(
        ["report", "--state-dir", str(state_dir), "--seq", str(target_seq), "--format", fmt]
    )
    if code != 0 and stderr:
        raise ValueError(stderr.strip())
    return stdout.encode("utf-8"), content_types[fmt]


def _notification_summary(state_dir: Path) -> dict[str, Any]:
    """Return non-secret SMTP settings suitable for rendering in the UI."""
    settings = config.load_config(state_dir)
    smtp = settings.get("smtp", {})
    alerts = settings.get("alerts", {})
    secrets = config.load_secrets(state_dir)
    smtp_secrets = secrets.get("smtp", {})
    if not isinstance(smtp, dict) or not isinstance(alerts, dict) or not isinstance(smtp_secrets, dict):
        raise TypeError("SMTP/alert configuration tables are malformed")
    return {
        "host": smtp.get("host", ""),
        "port": smtp.get("port", 587),
        "sender": smtp.get("from", ""),
        "username": smtp.get("username", ""),
        "implicit_tls": smtp.get("implicit_tls", False),
        "alert_to": alerts.get("to", ""),
        "password_set": isinstance(smtp_secrets.get("password"), str)
        and bool(smtp_secrets.get("password")),
    }


def _toml_quote(value: str) -> str:
    """Encode a string as a TOML basic string using JSON's compatible quoting."""
    return json.dumps(value, ensure_ascii=True)


def _save_notification_config(state_dir: Path, body: dict[str, Any]) -> dict[str, Any]:
    """Persist bounded SMTP configuration, keeping credentials in mode-0600 TOML."""
    store.check_permissions(state_dir)
    if not (state_dir / "keys" / "signing.pub").is_file():
        raise ValueError("state directory is not initialized")
    host = body.get("host")
    sender = body.get("sender")
    username = body.get("username", "")
    password = body.get("password", "")
    alert_to = body.get("alert_to", "")
    port = body.get("port", 587)
    implicit_tls = body.get("implicit_tls", False)
    for name, value, maximum in (
        ("host", host, 253), ("sender", sender, 320),
        ("username", username, 320), ("password", password, 4096),
        ("alert_to", alert_to, 320),
    ):
        if not isinstance(value, str) or len(value.encode("utf-8")) > maximum:
            raise ValueError(f"{name} must be a string of at most {maximum} UTF-8 bytes")
    host, sender = host.strip(), sender.strip()
    username, alert_to = username.strip(), alert_to.strip()
    if not host or not sender:
        raise ValueError("SMTP host and sender are required")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("SMTP port must be an integer from 1 to 65535")
    if not isinstance(implicit_tls, bool):
        raise TypeError("implicit_tls must be a boolean")
    if password and not username:
        raise ValueError("SMTP username is required when a password is supplied")
    previous = config.load_config(state_dir)
    old_smtp = previous.get("smtp", {})
    secrets = config.load_secrets(state_dir)
    smtp_secrets = secrets.get("smtp", {})
    if not isinstance(old_smtp, dict) or not isinstance(smtp_secrets, dict):
        raise TypeError("existing SMTP configuration is malformed")
    if username and not password:
        if username != old_smtp.get("username") or not isinstance(smtp_secrets.get("password"), str):
            raise ValueError("enter a password for this SMTP username")
        password = smtp_secrets["password"]

    smtp_toml = (
        "[smtp]\n"
        f"host = {_toml_quote(host)}\nport = {port}\nfrom = {_toml_quote(sender)}\n"
        f"implicit_tls = {'true' if implicit_tls else 'false'}\n"
    )
    if username:
        smtp_toml += f"username = {_toml_quote(username)}\n"
        secrets_toml = "[smtp]\n" + f"password = {_toml_quote(password)}\n"
    else:
        secrets_toml = "[smtp]\n"
    if alert_to:
        smtp_toml += "\n[alerts]\n" + f"to = {_toml_quote(alert_to)}\n"

    # Write credentials first; response payloads and logs never contain them.
    store.atomic_write(state_dir / "secrets.toml", secrets_toml.encode("utf-8"), mode=0o600)
    store.atomic_write(state_dir / "config.toml", smtp_toml.encode("utf-8"), mode=0o600)
    config.smtp_settings(state_dir)
    return _notification_summary(state_dir)


def _make_handler(default_state_dir: Path | None) -> type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(
            self,
            status: int,
            data: bytes,
            content_type: str,
            *,
            headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                (headers or {}).get(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data:; frame-src 'self' blob:; object-src 'none'; "
                    "base-uri 'none'; frame-ancestors 'none'",
                ),
            )
            if headers:
                for k, v in headers.items():
                    if k.lower() == "content-security-policy":
                        continue
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _browser_request_is_local(self) -> bool:
            """Reject DNS-rebinding hosts and cross-origin browser state changes."""
            try:
                host_url = urlparse("//" + self.headers.get("Host", ""))
                host = (host_url.hostname or "").lower()
                port = host_url.port
            except ValueError:
                return False
            if host not in {"127.0.0.1", "localhost"} or port != self.server.server_port:
                return False
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            origin_url = urlparse(origin)
            return (
                origin_url.scheme == "http"
                and (origin_url.hostname or "").lower() == host
                and origin_url.port == self.server.server_port
            )

        def _send_json(self, status: int, payload: Any) -> None:
            self._send_bytes(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def _read_json_body(self) -> dict[str, Any]:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError as exc:
                raise ValueError("invalid Content-Length") from exc
            if length < 0 or length > MAX_API_JSON_BYTES:
                raise ValueError("request body exceeds size limit")
            raw = self.rfile.read(length) if length else b"{}"
            obj = parse_json(raw, max_len=MAX_API_JSON_BYTES)
            if not isinstance(obj, dict):
                raise TypeError("request body must be a JSON object")
            return obj

        def _resolve_state_dir(self, value: str | None) -> Path:
            if value and value.strip():
                return Path(value.strip())
            if default_state_dir is not None:
                return default_state_dir
            raise ValueError("state_dir is required")

        def do_GET(self) -> None:
            if not self._browser_request_is_local():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "dashboard accepts local same-origin requests only"})
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                if parsed.path == "/":
                    nonce = secrets.token_urlsafe(18)
                    default_path = json.dumps(str(default_state_dir) if default_state_dir else "")
                    default_path = (
                        default_path.replace("<", "\\u003c")
                        .replace(">", "\\u003e")
                        .replace("&", "\\u0026")
                        .replace("\u2028", "\\u2028")
                        .replace("\u2029", "\\u2029")
                    )
                    html = _DASHBOARD_HTML.replace("__CSP_NONCE__", nonce).replace(
                        "__DEFAULT_STATE_DIR__", default_path
                    )
                    csp = (
                        "default-src 'self'; script-src 'self' 'nonce-"
                        + nonce
                        + "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                        "frame-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
                    )
                    self._send_bytes(
                        HTTPStatus.OK,
                        html.encode("utf-8"),
                        "text/html; charset=utf-8",
                        headers={"Content-Security-Policy": csp},
                    )
                    return

                if parsed.path == "/api/state":
                    raw_sd = qs.get("state_dir", [None])[0]
                    if not raw_sd and default_state_dir is None:
                        self._send_json(
                            HTTPStatus.OK,
                            {"initialized": False, "state_dir": "", "version": __version__},
                        )
                        return
                    sd = self._resolve_state_dir(raw_sd)
                    self._send_json(HTTPStatus.OK, collect_state_snapshot(sd))
                    return

                if parsed.path == "/api/findings":
                    sd = self._resolve_state_dir(qs.get("state_dir", [None])[0])
                    seq = int(qs.get("seq", ["0"])[0])
                    if seq < 1:
                        raise ValueError("seq must be >= 1")
                    self._send_json(HTTPStatus.OK, load_findings_payload(sd, seq))
                    return

                if parsed.path == "/api/report":
                    sd = self._resolve_state_dir(qs.get("state_dir", [None])[0])
                    seq_raw = qs.get("seq", [None])[0]
                    seq = int(seq_raw) if seq_raw else None
                    fmt = qs.get("format", ["html"])[0]
                    body, ctype = _render_report_payload(sd, seq, fmt)
                    extra = None
                    if qs.get("download", ["0"])[0] == "1":
                        ext = {"html": "html", "md": "md", "json": "json", "terminal": "txt"}.get(fmt, "txt")
                        extra = {"Content-Disposition": f'attachment; filename="sealwatch-report.{ext}"'}
                    self._send_bytes(HTTPStatus.OK, body, ctype, headers=extra)
                    return

                if parsed.path == "/api/bundle":
                    sd = self._resolve_state_dir(qs.get("state_dir", [None])[0])
                    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
                        tmp_path = Path(tmp.name)
                    try:
                        bundle.export_bundle(sd, tmp_path)
                        data = tmp_path.read_bytes()
                    finally:
                        with contextlib.suppress(OSError):
                            tmp_path.unlink()
                    self._send_bytes(
                        HTTPStatus.OK,
                        data,
                        "application/x-tar",
                        headers={"Content-Disposition": 'attachment; filename="sealwatch-bundle.tar"'},
                    )
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (OSError, ValueError, TypeError, RuntimeError, store.StoreError, baseline.BaselineError, tarfile.TarError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def do_POST(self) -> None:
            if not self._browser_request_is_local():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "dashboard accepts local same-origin requests only"})
                return
            parsed = urlparse(self.path)
            try:
                body = self._read_json_body()
                if parsed.path == "/api/init":
                    root = str(body.get("root", "")).strip()
                    if not root:
                        raise ValueError("root directory is required")
                    sd_raw = str(body.get("state_dir", "")).strip()
                    argv = ["init", root]
                    if sd_raw:
                        argv.extend(["--state-dir", sd_raw])
                    passphrase = body.get("passphrase")
                    unattended = body.get("unattended", True)
                    if not isinstance(unattended, bool):
                        raise ValueError("unattended must be a boolean")
                    if not unattended and not isinstance(passphrase, str):
                        raise ValueError("passphrase is required when unattended mode is disabled")
                    if unattended and not passphrase:
                        argv.append("--unattended")
                    if body.get("preset") == "common-junk":
                        argv.extend(["--preset", "common-junk"])
                    if body.get("one_file_system"):
                        argv.append("--one-file-system")
                    for pref in body.get("ignore_prefixes", []) or []:
                        if isinstance(pref, str) and pref:
                            argv.extend(["--ignore-prefix", pref])
                    for anc in body.get("anchors", []) or []:
                        if isinstance(anc, str) and anc:
                            argv.extend(["--anchor", anc])
                    code, out, err = _run_cli(argv, passphrase=passphrase if isinstance(passphrase, str) else None)
                    resolved_sd = sd_raw or str(store.default_state_root(Path(root).resolve().name))
                    self._send_json(
                        HTTPStatus.OK,
                        {"exit_code": code, "stdout": out, "stderr": err, "state_dir": resolved_sd},
                    )
                    return

                if parsed.path == "/api/configure-email":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    settings = _save_notification_config(sd, body)
                    self._send_json(HTTPStatus.OK, {"saved": True, "notification": settings})
                    return

                if parsed.path == "/api/scan":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    passphrase = body.get("passphrase")
                    code, out, err = _run_cli(
                        ["scan", "--state-dir", str(sd), "--json"],
                        passphrase=passphrase if isinstance(passphrase, str) else None,
                    )
                    parsed_out = None
                    if out.strip():
                        with contextlib.suppress(ValueError):
                            parsed_out = parse_json(out, max_len=64 * 1024 * 1024)
                    self._send_json(
                        HTTPStatus.OK,
                        {"exit_code": code, "result": parsed_out, "stdout": out, "stderr": err},
                    )
                    return

                if parsed.path == "/api/verify":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    from sealwatch import cli

                    store.check_permissions(sd)
                    pub_raw = str(body.get("pubkey_path", "")).strip()
                    anc_raw = str(body.get("anchors_path", "")).strip()
                    pub = signing.load_public(Path(pub_raw) if pub_raw else (sd / "keys" / "signing.pub"))
                    res: VerifyResult = (
                        verify_state(sd, pub, anchors_path=Path(anc_raw))
                        if anc_raw
                        else cli._verify_configured(sd, pub)
                    )
                    self._send_json(HTTPStatus.OK, res.to_dict())
                    return

                if parsed.path == "/api/accept":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    seq = int(body.get("seq", 0))
                    if seq < 1:
                        raise ValueError("seq must be >= 1")
                    argv = ["accept", "--state-dir", str(sd), "--seq", str(seq)]
                    if body.get("accept_all"):
                        argv.append("--all")
                    else:
                        for p in body.get("paths", []) or []:
                            if isinstance(p, str) and p:
                                argv.extend(["--path", p])
                    passphrase = body.get("passphrase")
                    code, out, err = _run_cli(argv, passphrase=passphrase if isinstance(passphrase, str) else None)
                    self._send_json(HTTPStatus.OK, {"exit_code": code, "stdout": out, "stderr": err})
                    return

                if parsed.path == "/api/reconfigure":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    argv = ["reconfigure", "--state-dir", str(sd)]
                    for pref in body.get("ignore_prefixes", []) or []:
                        if isinstance(pref, str) and pref:
                            argv.extend(["--ignore-prefix", pref])
                    if body.get("one_file_system"):
                        argv.append("--one-file-system")
                    if "anchor_destinations" in body:
                        destinations = body.get("anchor_destinations")
                        if not isinstance(destinations, list) or any(
                            not isinstance(item, str) or not item.strip() for item in destinations
                        ):
                            raise ValueError("anchor_destinations must be a list of non-empty strings")
                        argv.append("--clear-anchors")
                        for destination in destinations:
                            argv.extend(["--anchor", destination.strip()])
                    passphrase = body.get("passphrase")
                    code, out, err = _run_cli(argv, passphrase=passphrase if isinstance(passphrase, str) else None)
                    self._send_json(HTTPStatus.OK, {"exit_code": code, "stdout": out, "stderr": err})
                    return

                if parsed.path == "/api/recover":
                    sd = self._resolve_state_dir(body.get("state_dir"))
                    passphrase = body.get("passphrase")
                    code, out, err = _run_cli(
                        ["recover", "--state-dir", str(sd)],
                        passphrase=passphrase if isinstance(passphrase, str) else None,
                    )
                    self._send_json(HTTPStatus.OK, {"exit_code": code, "stdout": out, "stderr": err})
                    return

                if parsed.path == "/api/verify-bundle":
                    b64 = body.get("bundle_b64")
                    if not isinstance(b64, str) or not b64:
                        raise ValueError("bundle_b64 is required")
                    raw = base64.b64decode(b64, validate=True)
                    expect_fp = "".join(str(body.get("expect_fingerprint", "")).split()) or None
                    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
                        tmp.write(raw)
                        tmp_path = Path(tmp.name)
                    try:
                        res = bundle.verify_bundle(tmp_path, expect_fingerprint=expect_fp)
                    finally:
                        with contextlib.suppress(OSError):
                            tmp_path.unlink()
                    self._send_json(HTTPStatus.OK, res.to_dict())
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (
                OSError,
                ValueError,
                TypeError,
                RuntimeError,
                store.StoreError,
                baseline.BaselineError,
                chain.ChainError,
                tarfile.TarError,
            ) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return DashboardHandler


def create_server(
    state_dir: Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingHTTPServer:
    """Create the local SealWatch dashboard HTTP server."""
    try:
        parsed_host = ipaddress.ip_address(host)
        is_supported_loopback = parsed_host == ipaddress.ip_address("127.0.0.1")
    except ValueError:
        is_supported_loopback = host.lower() == "localhost"
    if not is_supported_loopback:
        raise ValueError("dashboard must bind to a loopback host; remote access is unsupported")
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return ThreadingHTTPServer((host, port), _make_handler(state_dir))


def serve_dashboard(
    state_dir: Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> int:
    """Start the interactive SealWatch dashboard server until interrupted."""
    server = create_server(state_dir, host=host, port=port)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"SealWatch dashboard running at {url}")
    if state_dir is not None:
        print(f"State directory: {state_dir}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping SealWatch dashboard.")
    finally:
        server.server_close()
    return 0


_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SealWatch — Tamper-Evident FIM Console</title>
<style>
  :root {
    --bg: #0b101b; --surface: #121a2b; --surface-2: #192338; --border: #27344f;
    --text: #e6edf7; --muted: #93a4c3; --accent: #38bdf8; --accent-2: #818cf8;
    --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --info: #60a5fa;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  [data-theme="light"] {
    --bg: #f4f7fb; --surface: #ffffff; --surface-2: #eef2f8; --border: #d5dfec;
    --text: #0f172a; --muted: #475569; --accent: #0284c7; --accent-2: #4f46e5;
    --ok: #16a34a; --warn: #d97706; --bad: #dc2626; --info: #2563eb;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.45; }
  header {
    display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
    padding: 14px 22px; background: var(--surface); border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 20;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.05rem; }
  .pill { padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; letter-spacing: .03em; }
  .pill-ok { background: color-mix(in srgb, var(--ok) 18%, transparent); color: var(--ok); border: 1px solid var(--ok); }
  .pill-warn { background: color-mix(in srgb, var(--warn) 18%, transparent); color: var(--warn); border: 1px solid var(--warn); }
  .pill-bad { background: color-mix(in srgb, var(--bad) 18%, transparent); color: var(--bad); border: 1px solid var(--bad); }
  .pill-info { background: color-mix(in srgb, var(--info) 18%, transparent); color: var(--info); border: 1px solid var(--info); }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  input, select, textarea {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 10px; font-family: inherit; font-size: 1rem;
  }
  input, select, button { min-height: 44px; }
  :focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
  input.mono, textarea.mono { font-family: var(--mono); font-size: 0.82rem; }
  button {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 12px; font-size: 1rem; font-weight: 600; cursor: pointer;
  }
  button:hover { border-color: var(--accent); }
  button.primary { background: var(--accent); color: #06121e; border-color: var(--accent); }
  button.danger { background: var(--bad); color: #fff; border-color: var(--bad); }
  main { max-width: 1320px; margin: 0 auto; padding: 18px 22px 48px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .card h3 { margin: 0 0 6px; font-size: 0.8rem; text-transform: uppercase; color: var(--muted); letter-spacing: .04em; }
  .kpi { font-size: 1.35rem; font-weight: 700; }
  .sub { font-size: 0.82rem; color: var(--muted); margin-top: 4px; word-break: break-all; }
  .mono { font-family: var(--mono); }
  .tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .tab { background: transparent; border: 1px solid transparent; padding: 7px 14px; border-radius: 7px; color: var(--muted); }
  .tab.active { background: var(--surface-2); border-color: var(--border); color: var(--text); }
  .panel { display: none; }
  .panel.active { display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: .04em; }
  tr:hover td { background: color-mix(in srgb, var(--surface-2) 55%, transparent); }
  .sev { font-weight: 700; font-size: 0.75rem; padding: 2px 7px; border-radius: 4px; text-transform: uppercase; }
  .sev-high { background: color-mix(in srgb, var(--bad) 22%, transparent); color: var(--bad); }
  .sev-medium { background: color-mix(in srgb, var(--warn) 22%, transparent); color: var(--warn); }
  .sev-low, .sev-info { background: color-mix(in srgb, var(--info) 20%, transparent); color: var(--info); }
  .tag { display: inline-block; font-size: 0.75rem; padding: 2px 7px; margin: 2px 4px 2px 0; border-radius: 4px; background: var(--surface-2); border: 1px solid var(--border); font-family: var(--mono); }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; }
  .split { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
  pre { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow: auto; font-family: var(--mono); font-size: 0.8rem; max-height: 380px; }
  .toast { position: fixed; right: 18px; bottom: 18px; background: var(--surface-2); border: 1px solid var(--accent); padding: 10px 14px; border-radius: 8px; font-size: 0.86rem; display: none; z-index: 50; max-width: 440px; }
  .hidden { display: none !important; }
  dialog { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 10px; padding: 18px; max-width: 560px; width: 92%; }
  dialog::backdrop { background: rgba(0,0,0,0.6); }
  label { display: block; font-size: 0.82rem; color: var(--muted); margin: 8px 0 4px; }
  .full { width: 100%; }
  @media (max-width: 720px) {
    header { padding: 12px; position: static; }
    main { padding: 12px 10px 32px; }
    .split { grid-template-columns: minmax(0, 1fr); }
    .toolbar { width: 100%; }
    .toolbar input { min-width: 0 !important; width: 100%; }
    table { display: block; overflow-x: auto; white-space: nowrap; }
    th, td { white-space: normal; min-width: 92px; }
    .tabs { overflow-x: auto; flex-wrap: nowrap; }
    .tab { flex: 0 0 auto; }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>SealWatch</span>
    <span id="version-badge" class="pill pill-info">v0.1.0</span>
    <span id="status-badge" class="pill pill-info">NO STATE</span>
  </div>
  <div class="toolbar">
    <input id="state-dir-input" class="mono" style="min-width:260px" placeholder="/path/to/state-dir">
    <button id="load-state-btn">Load State</button>
    <button id="open-init-btn">Init New Folder</button>
    <button id="scan-btn" class="primary">Run Scan</button>
    <button id="verify-btn">Verify</button>
    <button id="theme-btn" title="Toggle light/dark">Theme</button>
  </div>
</header>

<main>
  <div id="uninit-banner" class="card hidden" style="margin-bottom:16px">
    <h3>No Initialized State Selected</h3>
    <p>Enter an existing SealWatch state directory above and click <strong>Load State</strong>, or click <strong>Init New Folder</strong> to initialize monitoring on a directory.</p>
  </div>

  <div class="grid-4" id="kpi-grid">
    <div class="card"><h3>Monitored Root</h3><div id="kpi-root" class="kpi mono">-</div><div id="kpi-host" class="sub mono">host_id: -</div></div>
    <div class="card"><h3>Latest Baseline</h3><div id="kpi-baseline" class="kpi">-</div><div id="kpi-files" class="sub">-</div></div>
    <div class="card"><h3>Signed Log Chain</h3><div id="kpi-log" class="kpi">-</div><div id="kpi-fp" class="sub mono">key_fp: -</div></div>
    <div class="card"><h3>Anchors</h3><div id="kpi-anchors" class="kpi">-</div><div id="kpi-verify-msg" class="sub">-</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="findings">Findings &amp; Accept</button>
    <button class="tab" data-tab="timeline">Log Chain</button>
    <button class="tab" data-tab="verify">Verify &amp; Anchors</button>
    <button class="tab" data-tab="baselines">Baselines &amp; Reconfigure</button>
    <button class="tab" data-tab="reports">Reports &amp; Bundles</button>
    <button class="tab" data-tab="keyinfo">Key &amp; Threat Limits</button>
  </div>

  <section id="tab-findings" class="panel active">
    <div class="card" style="margin-bottom:14px">
      <div class="row" style="justify-content:space-between">
        <div class="row" style="margin:0">
          <select id="filter-sev"><option value="">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select>
          <select id="filter-kind"><option value="">All kinds</option><option value="added">added</option><option value="modified">modified</option><option value="deleted">deleted</option><option value="meta">meta</option><option value="moved">moved</option></select>
          <input id="filter-search" placeholder="Filter path or tag..." style="min-width:220px">
          <span id="findings-seq-label" class="sub"></span>
        </div>
        <div class="row" style="margin:0">
          <button id="accept-selected-btn">Accept Selected</button>
          <button id="accept-all-btn" class="primary">Accept All</button>
        </div>
      </div>
      <table>
        <thead><tr><th style="width:28px"><input type="checkbox" id="select-all-cb"></th><th>Severity</th><th>Kind</th><th>Path</th><th>Risk Tags (heuristic) &amp; Details</th></tr></thead>
        <tbody id="findings-tbody"></tbody>
      </table>
    </div>
    <div class="split">
      <div class="card"><h3>Unverified Paths (Scan Errors)</h3><div id="unverified-box" class="sub">None</div></div>
      <div class="card"><h3>Unstable / Ignored Coverage</h3><div id="coverage-box" class="sub">None</div></div>
    </div>
  </section>

  <section id="tab-timeline" class="panel">
    <div class="split">
      <div class="card">
        <h3>Hash-Chained Log (<span id="log-count">0</span> entries)</h3>
        <table>
          <thead><tr><th>Seq</th><th>Event</th><th>Claimed Time</th><th>Summary</th><th>Entry Hash</th></tr></thead>
          <tbody id="log-tbody"></tbody>
        </table>
      </div>
      <div class="card">
        <h3>Selected Entry &amp; Findings</h3>
        <pre id="entry-detail">Click a log entry to inspect its signed payload and findings.</pre>
      </div>
    </div>
  </section>

  <section id="tab-verify" class="panel">
    <div class="split">
      <div class="card">
        <h3>Cryptographic Verification</h3>
        <label>Optional External Anchors File (--anchors)</label>
        <input id="verify-anchors-input" class="full mono" placeholder="/path/to/anchors.txt">
        <label>Optional Public Key (--pubkey)</label>
        <input id="verify-pubkey-input" class="full mono" placeholder="/path/to/signing.pub">
        <div class="row" style="margin-top:12px">
          <button id="run-verify-custom-btn" class="primary">Run Verification</button>
          <button id="run-recover-btn" class="danger">Run Recover (V011)</button>
        </div>
        <pre id="verify-output">No verification run yet.</pre>
      </div>
      <div class="card">
        <h3>Anchors Queue</h3>
        <p class="sub">Sent (<span id="sent-count">0</span>) / Pending (<span id="pending-count">0</span>)</p>
        <pre id="anchors-detail">[]</pre>
      </div>
    </div>
  </section>

  <section id="tab-baselines" class="panel">
    <div class="split">
      <div class="card">
        <h3>Signed Baseline Versions</h3>
        <table>
          <thead><tr><th>Seq</th><th>Files</th><th>Files Digest</th><th>Options</th></tr></thead>
          <tbody id="baselines-tbody"></tbody>
        </table>
      </div>
      <div class="card">
        <h3>Reconfigure Signed Options</h3>
        <label>Ignore Prefixes (one per line)</label>
        <textarea id="reconf-ignores" class="full mono" rows="4" placeholder=".git/&#10;node_modules/"></textarea>
        <label>Replace Signed Anchor Destinations (one per line: file:/absolute/path or email:address)</label>
        <textarea id="reconf-anchors" class="full mono" rows="3" placeholder="file:/mnt/remote/anchors.txt&#10;email:security@example.org"></textarea>
        <label><input type="checkbox" id="reconf-ofs"> One File System (--one-file-system)</label>
        <div class="row" style="margin-top:12px">
          <button id="run-reconf-btn" class="primary">Reconfigure &amp; Sign New Baseline</button>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-reports" class="panel">
    <div class="split">
      <div class="card">
        <h3>Generate Report</h3>
        <div class="row">
          <input id="report-seq" type="number" min="1" placeholder="Latest seq" style="width:120px">
          <select id="report-fmt"><option value="html">HTML (self-contained)</option><option value="md">Markdown</option><option value="json">JSON</option><option value="terminal">Terminal</option></select>
          <button id="preview-report-btn" class="primary">Preview</button>
          <button id="download-report-btn">Download</button>
        </div>
        <iframe id="report-iframe" title="Generated report preview" sandbox="" referrerpolicy="no-referrer" style="width:100%;height:420px;border:1px solid var(--border);border-radius:8px;background:#fff;display:none"></iframe>
        <pre id="report-pre">Select a format and click Preview.</pre>
      </div>
      <div class="card">
        <h3>Offline Verification Bundles</h3>
        <div class="row">
          <button id="export-bundle-btn" class="primary">Download Export Bundle (.tar)</button>
        </div>
        <hr style="border:0;border-top:1px solid var(--border);margin:14px 0">
        <label>Verify External Bundle (.tar)</label>
        <input id="bundle-file-input" type="file" accept=".tar" class="full">
        <p class="sub">Browser upload is limited to approximately 12 MiB per bundle. Use the CLI verifier for larger archives.</p>
        <label>Expected Fingerprint (--expect-fingerprint, recommended)</label>
        <input id="bundle-fp-input" class="full mono" placeholder="64-hex or grouped fingerprint">
        <div class="row" style="margin-top:10px">
          <button id="verify-bundle-btn">Verify Bundle</button>
        </div>
        <pre id="bundle-verify-out">No bundle verified yet.</pre>
      </div>
    </div>
  </section>

  <section id="tab-keyinfo" class="panel">
    <div class="split">
      <div class="card">
        <h3>Signing Key Info (Ed25519)</h3>
        <p class="sub">Record this fingerprint out-of-band (paper, email, or separate host) to verify offline bundles:</p>
        <pre id="keyinfo-pre">-</pre>
        <p id="key-enc-note" class="sub"></p>
      </div>
      <div class="card">
        <h3>What SealWatch Guarantees &amp; Cannot Guarantee</h3>
        <ul class="sub" style="line-height:1.6">
          <li><strong>Detects, does not prevent:</strong> SealWatch cannot stop root from editing files.</li>
          <li><strong>Hash chain + Ed25519:</strong> Editing/deleting middle entries is detected with only the public key.</li>
          <li><strong>Independent anchors:</strong> Deleting newest entries or rolling back the log requires an independently controlled anchor destination.</li>
          <li><strong>Timelines are claimed:</strong> Local timestamps are attacker-controllable; anchor receipt time is authoritative.</li>
          <li><strong>Passphrases:</strong> Never passed via CLI argv or environment variables; sent over an anonymous OS pipe fd.</li>
        </ul>
      </div>
      <div class="card">
        <h3>Email Anchors &amp; Alerts</h3>
        <p class="sub">Credentials are saved separately in mode-0600 <code>secrets.toml</code>. Leave the password blank to keep the current password; clear the username to remove SMTP authentication. SMTP is not contacted when saving. Email anchor recipients are fixed in the signed baseline at initialization; alerts use the recipient below.</p>
        <label for="smtp-host">SMTP Host</label><input id="smtp-host" class="full" autocomplete="off">
        <div class="row">
          <div><label for="smtp-port">Port</label><input id="smtp-port" type="number" min="1" max="65535" value="587"></div>
          <label style="margin-top:24px"><input id="smtp-implicit-tls" type="checkbox"> Implicit TLS for anchors (usually port 465; alerts use STARTTLS)</label>
        </div>
        <label for="smtp-sender">From Address</label><input id="smtp-sender" class="full" autocomplete="off">
        <label for="smtp-alert-to">Alert Recipient (optional)</label><input id="smtp-alert-to" class="full" autocomplete="off">
        <label for="smtp-username">SMTP Username (optional)</label><input id="smtp-username" class="full" autocomplete="username">
        <label for="smtp-password">SMTP Password</label><input id="smtp-password" type="password" class="full" autocomplete="new-password">
        <p id="smtp-status" class="sub">Load a state to view or save notification settings.</p>
        <button id="save-smtp-btn" class="primary">Save Notification Settings</button>
      </div>
    </div>
  </section>
</main>

<dialog id="init-dialog">
  <h3 style="margin-top:0">Initialize Monitored Directory</h3>
  <label>Target Directory to Monitor</label>
  <input id="init-root" class="full mono" placeholder="/var/www/html">
  <label>State Directory (optional; defaults to ~/.local/state/sealwatch/&lt;name&gt;)</label>
  <input id="init-state" class="full mono" placeholder="/tmp/sealwatch-state">
  <label>Ignore Preset</label>
  <select id="init-preset" class="full"><option value="">None (monitor everything)</option><option value="common-junk">common-junk (.git/, node_modules/, __pycache__/, .cache/)</option></select>
  <label>Extra Ignore Prefixes (one per line)</label>
  <textarea id="init-ignores" class="full mono" rows="2"></textarea>
  <label>Anchors (one per line, e.g. file:/mnt/anchors/host.txt)</label>
  <textarea id="init-anchors" class="full mono" rows="2"></textarea>
  <label><input type="checkbox" id="init-ofs"> One File System</label>
  <label><input type="checkbox" id="init-unattended" checked> Unattended (unencrypted signing key)</label>
  <label>Passphrase (if not unattended)</label>
  <input id="init-pass" type="password" class="full">
  <div class="row" style="margin-top:14px;justify-content:flex-end">
    <button id="init-cancel-btn">Cancel</button>
    <button id="init-submit-btn" class="primary">Initialize</button>
  </div>
</dialog>

<dialog id="pass-dialog">
  <h3 style="margin-top:0">Signing Key Passphrase</h3>
  <p class="sub">The signing key is encrypted. Enter the passphrase (transmitted via pipe fd, never argv).</p>
  <input id="pass-input" type="password" class="full">
  <div class="row" style="margin-top:14px;justify-content:flex-end">
    <button id="pass-cancel-btn">Cancel</button>
    <button id="pass-ok-btn" class="primary">Continue</button>
  </div>
</dialog>

<div id="toast" class="toast"></div>

<script nonce="__CSP_NONCE__">
const DEFAULT_SD = __DEFAULT_STATE_DIR__;
let STATE = null;
let CURRENT_FINDINGS = [];
let CURRENT_SEQ = null;

const $ = (id) => document.getElementById(id);
function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "var(--bad)" : "var(--accent)";
  el.style.display = "block";
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.style.display = "none"; }, 4500);
}

function fmtTime(ns) {
  if (!ns) return "-";
  const d = new Date(Number(BigInt(ns) / 1000000n));
  return isNaN(d.getTime()) ? String(ns) : d.toISOString().replace("T", " ").slice(0, 19) + " UTC (claimed)";
}

async function apiGet(url) {
  const r = await fetch(url);
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

async function apiPost(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

function askPassphraseIfNeeded() {
  if (!STATE || !STATE.key_encrypted) return Promise.resolve(null);
  return new Promise((resolve) => {
    const dlg = $("pass-dialog");
    $("pass-input").value = "";
    dlg.showModal();
    const cleanup = (val) => { dlg.close(); resolve(val); };
    $("pass-ok-btn").onclick = () => cleanup($("pass-input").value);
    $("pass-cancel-btn").onclick = () => cleanup(undefined);
  });
}

function activeStateDir() {
  return $("state-dir-input").value.trim();
}

async function refreshState() {
  const sd = activeStateDir();
  try {
    STATE = await apiGet("/api/state?state_dir=" + encodeURIComponent(sd));
  } catch (e) {
    toast(e.message, true);
    return;
  }
  renderState();
}

function renderState() {
  const badge = $("status-badge");
  if (!STATE || !STATE.initialized) {
    $("uninit-banner").classList.remove("hidden");
    badge.textContent = "NOT INITIALIZED";
    badge.className = "pill pill-info";
    $("kpi-root").textContent = "-";
    $("kpi-host").textContent = "host_id: -";
    $("kpi-baseline").textContent = "-";
    $("kpi-files").textContent = "-";
    $("kpi-log").textContent = "-";
    $("kpi-fp").textContent = "key_fp: -";
    $("kpi-anchors").textContent = "-";
    $("kpi-verify-msg").textContent = "-";
    return;
  }
  $("uninit-banner").classList.add("hidden");
  $("state-dir-input").value = STATE.state_dir;
  $("version-badge").textContent = "v" + STATE.version;

  const v = STATE.verify;
  const fObj = STATE.latest_findings;
  CURRENT_FINDINGS = fObj ? fObj.findings : [];
  CURRENT_SEQ = fObj ? fObj.seq : null;

  if (!v.ok) {
    badge.textContent = v.exit_code === 3 ? "DEGRADED (EXIT 3)" : "INTEGRITY FAILURE (EXIT 2)";
    badge.className = v.exit_code === 3 ? "pill pill-warn" : "pill pill-bad";
  } else if (CURRENT_FINDINGS.length > 0 || (fObj && (fObj.unverified.length || fObj.unstable.length))) {
    badge.textContent = "CHANGES FOUND";
    badge.className = "pill pill-warn";
  } else {
    badge.textContent = "VERIFIED CLEAN";
    badge.className = "pill pill-ok";
  }

  $("kpi-root").textContent = STATE.root_display || "-";
  $("kpi-host").textContent = "host_id: " + (STATE.host_id || "-");

  const latestB = STATE.baselines.length ? STATE.baselines[STATE.baselines.length - 1] : null;
  $("kpi-baseline").textContent = latestB ? "v" + latestB.baseline_seq : "-";
  $("kpi-files").textContent = latestB ? latestB.count + " paths recorded" : "-";

  $("kpi-log").textContent = STATE.log.length + " entries";
  $("kpi-fp").textContent = "fp: " + (STATE.key_fp || "").slice(0, 16) + "...";

  $("kpi-anchors").textContent = STATE.anchors.sent.length + " sent / " + STATE.anchors.pending.length + " pending";
  $("kpi-verify-msg").textContent = v.ok ? "All chain & signature checks passed" : v.issues.length + " verification issue(s)";

  renderFindings();
  renderTimeline();
  renderBaselines();
  renderVerifyAndAnchors();
  $("keyinfo-pre").textContent = "Grouped Fingerprint:\n" + STATE.grouped_fp + "\n\nHex:\n" + STATE.key_fp;
  $("key-enc-note").textContent = "Private-key status: " + (STATE.key_status || "unknown") + ".";
  const smtp = STATE.notification || {};
  $("smtp-host").value = smtp.host || "";
  $("smtp-port").value = smtp.port || 587;
  $("smtp-sender").value = smtp.sender || "";
  $("smtp-alert-to").value = smtp.alert_to || "";
  $("smtp-username").value = smtp.username || "";
  $("smtp-password").value = "";
  $("smtp-implicit-tls").checked = Boolean(smtp.implicit_tls);
  $("smtp-status").textContent = smtp.host
    ? "SMTP settings loaded; password " + (smtp.password_set ? "is stored (not displayed)." : "is not stored.")
    : "SMTP is not configured yet. Email anchors and alerts remain unavailable until configured.";
}

function renderFindings() {
  const tbody = $("findings-tbody");
  tbody.replaceChildren();
  const sevF = $("filter-sev").value;
  const kindF = $("filter-kind").value;
  const q = $("filter-search").value.trim().toLowerCase();
  $("findings-seq-label").textContent = CURRENT_SEQ ? "Showing scan/event seq #" + CURRENT_SEQ : "No findings file";

  const filtered = CURRENT_FINDINGS.filter((f) => {
    if (sevF && (f.severity || "low") !== sevF) return false;
    if (kindF && f.kind !== kindF) return false;
    if (q) {
      const hay = ((f.path_display || "") + " " + (f.tags || []).join(" ")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "sub";
    td.textContent = "No findings match the current filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (const f of filtered) {
      const tr = document.createElement("tr");
      const tdCb = document.createElement("td");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.className = "finding-cb";
      cb.dataset.pathB64 = f.path_b64 || "";
      tdCb.appendChild(cb);

      const tdSev = document.createElement("td");
      const sevSpan = document.createElement("span");
      const sev = f.severity || "low";
      sevSpan.className = "sev sev-" + sev;
      sevSpan.textContent = sev;
      tdSev.appendChild(sevSpan);

      const tdKind = document.createElement("td");
      tdKind.className = "mono";
      tdKind.textContent = f.kind || "-";

      const tdPath = document.createElement("td");
      tdPath.className = "mono";
      tdPath.textContent = f.path_display || f.path_b64 || "-";

      const tdDet = document.createElement("td");
      for (const tag of (f.tags || [])) {
        const t = document.createElement("span");
        t.className = "tag";
        t.textContent = tag;
        tdDet.appendChild(t);
      }
      const meta = document.createElement("div");
      meta.className = "sub mono";
      const parts = [];
      if (f.from_path_display) parts.push("from: " + f.from_path_display);
      if (f.before && f.after) {
        if (f.before.sha256 !== f.after.sha256) parts.push("sha256: " + (f.before.sha256||"").slice(0,8) + " -> " + (f.after.sha256||"").slice(0,8));
        if (f.before.mode !== f.after.mode) parts.push("mode: " + f.before.mode.toString(8) + " -> " + f.after.mode.toString(8));
      } else if (f.after) {
        parts.push("size=" + f.after.size + " mode=" + (f.after.mode || 0).toString(8));
      }
      meta.textContent = parts.join(" | ");
      tdDet.appendChild(meta);

      tr.append(tdCb, tdSev, tdKind, tdPath, tdDet);
      tbody.appendChild(tr);
    }
  }

  const fObj = STATE.latest_findings;
  const unv = fObj ? fObj.unverified : [];
  const uns = fObj ? fObj.unstable : [];
  const ign = fObj ? fObj.ignored : { count: 0, rules: [] };
  $("unverified-box").textContent = unv.length ? unv.map(u => (u.path_display || u.path_b64) + ": " + u.reason).join("\n") : "None (all paths readable)";
  $("coverage-box").textContent = "Unstable: " + uns.length + " | Ignored: " + (ign.count || 0) + " paths by " + (ign.rules ? ign.rules.length : 0) + " rule(s)";
}

function renderTimeline() {
  $("log-count").textContent = STATE.log.length;
  const tbody = $("log-tbody");
  tbody.replaceChildren();
  for (const item of [...STATE.log].reverse()) {
    const tr = document.createElement("tr");
    tr.style.cursor = "pointer";
    const s = item.summary || {};
    const sumTxt = `+${s.added||0} ~${s.modified||0} -${s.deleted||0} meta:${s.meta||0} unv:${s.unverified||0}`;
    for (const val of [item.seq, item.event, fmtTime(item.claimed_time_ns), sumTxt, (item.entry_hash||"").slice(0,16) + "..."]) {
      const td = document.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }
    tr.onclick = async () => {
      try {
        const f = await apiGet("/api/findings?state_dir=" + encodeURIComponent(STATE.state_dir) + "&seq=" + item.seq);
        $("entry-detail").textContent = JSON.stringify({ entry: item, findings: f }, null, 2);
      } catch (e) {
        $("entry-detail").textContent = JSON.stringify(item, null, 2);
      }
    };
    tbody.appendChild(tr);
  }
}

function renderBaselines() {
  const tbody = $("baselines-tbody");
  tbody.replaceChildren();
  for (const b of [...STATE.baselines].reverse()) {
    const tr = document.createElement("tr");
    const c1 = document.createElement("td"); c1.textContent = "v" + b.baseline_seq;
    const c2 = document.createElement("td"); c2.textContent = b.count;
    const c3 = document.createElement("td"); c3.className = "mono"; c3.textContent = (b.files_digest || "").slice(0, 16) + "...";
    const c4 = document.createElement("td"); c4.className = "mono"; c4.textContent = JSON.stringify(b.options);
    tr.append(c1, c2, c3, c4);
    tbody.appendChild(tr);
  }
  if (STATE.baselines.length) {
    const latest = STATE.baselines[STATE.baselines.length - 1];
    $("reconf-ignores").value = (latest.options.ignore || []).map(r => r.value).join("\n");
    $("reconf-anchors").value = (latest.options.anchors || []).map(a => a.type === "file" ? "file:" + a.path : "email:" + a.to).join("\n");
    $("reconf-ofs").checked = Boolean(latest.options.one_file_system);
  }
}

function renderVerifyAndAnchors() {
  const verification = { ...STATE.verify };
  if (STATE.log_read_error) verification.log_read_error = STATE.log_read_error;
  if (STATE.incomplete_trailing) verification.incomplete_trailing = true;
  $("verify-output").textContent = JSON.stringify(verification, null, 2);
  $("sent-count").textContent = STATE.anchors.sent.length;
  $("pending-count").textContent = STATE.anchors.pending.length;
  $("anchors-detail").textContent = JSON.stringify(STATE.anchors, null, 2);
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    $("tab-" + btn.dataset.tab).classList.add("active");
  };
});

$("theme-btn").onclick = () => {
  document.documentElement.dataset.theme = document.documentElement.dataset.theme === "light" ? "" : "light";
};
$("load-state-btn").onclick = refreshState;
$("filter-sev").onchange = renderFindings;
$("filter-kind").onchange = renderFindings;
$("filter-search").oninput = renderFindings;
$("select-all-cb").onchange = (e) => {
  document.querySelectorAll(".finding-cb").forEach(cb => { cb.checked = e.target.checked; });
};

$("open-init-btn").onclick = () => $("init-dialog").showModal();
$("init-cancel-btn").onclick = () => $("init-dialog").close();
$("init-submit-btn").onclick = async () => {
  try {
    const res = await apiPost("/api/init", {
      root: $("init-root").value.trim(),
      state_dir: $("init-state").value.trim(),
      preset: $("init-preset").value,
      ignore_prefixes: $("init-ignores").value.split("\n").map(s => s.trim()).filter(Boolean),
      anchors: $("init-anchors").value.split("\n").map(s => s.trim()).filter(Boolean),
      one_file_system: $("init-ofs").checked,
      unattended: $("init-unattended").checked,
      passphrase: $("init-pass").value,
    });
    $("init-dialog").close();
    $("state-dir-input").value = res.state_dir;
    toast("Initialized (exit " + res.exit_code + ")");
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

$("scan-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  const pass = await askPassphraseIfNeeded();
  if (pass === undefined) return;
  try {
    const res = await apiPost("/api/scan", { state_dir: STATE.state_dir, passphrase: pass });
    toast("Scan finished (exit " + res.exit_code + ")", res.exit_code >= 2);
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

$("verify-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  try {
    const res = await apiPost("/api/verify", { state_dir: STATE.state_dir });
    $("verify-output").textContent = JSON.stringify(res, null, 2);
    toast(res.ok ? "Verification passed" : "Verification failed (exit " + res.exit_code + ")", !res.ok);
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

$("run-verify-custom-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  try {
    const res = await apiPost("/api/verify", {
      state_dir: STATE.state_dir,
      anchors_path: $("verify-anchors-input").value.trim(),
      pubkey_path: $("verify-pubkey-input").value.trim(),
    });
    $("verify-output").textContent = JSON.stringify(res, null, 2);
    toast(res.ok ? "Verification passed" : "Verification failed (exit " + res.exit_code + ")", !res.ok);
  } catch (e) { toast(e.message, true); }
};

$("run-recover-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  if (!confirm("Recovery preserves the incomplete log tail and appends a signed recovery event. Continue?")) return;
  const pass = await askPassphraseIfNeeded();
  if (pass === undefined) return;
  try {
    const res = await apiPost("/api/recover", { state_dir: STATE.state_dir, passphrase: pass });
    toast("Recover finished (exit " + res.exit_code + "): " + (res.stdout || res.stderr), res.exit_code !== 0);
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

async function doAccept(all) {
  if (!STATE || !STATE.initialized || !CURRENT_SEQ) return toast("No scan findings available", true);
  if (all && !confirm("Accept every finding in the current event into a new signed baseline? Review the report first.")) return;
  const paths = [...document.querySelectorAll(".finding-cb:checked")].map(cb => cb.dataset.pathB64).filter(Boolean);
  if (!all && !paths.length) return toast("Select at least one finding", true);
  const pass = await askPassphraseIfNeeded();
  if (pass === undefined) return;
  try {
    const res = await apiPost("/api/accept", {
      state_dir: STATE.state_dir, seq: CURRENT_SEQ, accept_all: all, paths, passphrase: pass,
    });
    toast("Accepted into new baseline (exit " + res.exit_code + ")", res.exit_code !== 0);
    await refreshState();
  } catch (e) { toast(e.message, true); }
}
$("accept-selected-btn").onclick = () => doAccept(false);
$("accept-all-btn").onclick = () => doAccept(true);

$("run-reconf-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  if (!confirm("Reconfiguration creates a new signed baseline from the current filesystem under these options. Continue?")) return;
  const pass = await askPassphraseIfNeeded();
  if (pass === undefined) return;
  try {
    const res = await apiPost("/api/reconfigure", {
      state_dir: STATE.state_dir,
      ignore_prefixes: $("reconf-ignores").value.split("\n").map(s => s.trim()).filter(Boolean),
      anchor_destinations: $("reconf-anchors").value.split("\n").map(s => s.trim()).filter(Boolean),
      one_file_system: $("reconf-ofs").checked,
      passphrase: pass,
    });
    toast("Reconfigured (exit " + res.exit_code + ")", res.exit_code !== 0);
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

$("save-smtp-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  try {
    const res = await apiPost("/api/configure-email", {
      state_dir: STATE.state_dir,
      host: $("smtp-host").value.trim(),
      port: Number($("smtp-port").value),
      sender: $("smtp-sender").value.trim(),
      alert_to: $("smtp-alert-to").value.trim(),
      username: $("smtp-username").value.trim(),
      password: $("smtp-password").value,
      implicit_tls: $("smtp-implicit-tls").checked,
    });
    $("smtp-password").value = "";
    toast("Notification settings saved; SMTP delivery has not been tested.");
    await refreshState();
  } catch (e) { toast(e.message, true); }
};

$("preview-report-btn").onclick = async () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  const seq = $("report-seq").value.trim();
  const fmt = $("report-fmt").value;
  const url = "/api/report?state_dir=" + encodeURIComponent(STATE.state_dir) + "&format=" + encodeURIComponent(fmt) + (seq ? "&seq=" + encodeURIComponent(seq) : "");
  const r = await fetch(url);
  const txt = await r.text();
  if (!r.ok) return toast(txt, true);
  if (fmt === "html") {
    $("report-pre").style.display = "none";
    $("report-iframe").style.display = "block";
    $("report-iframe").srcdoc = txt;
  } else {
    $("report-iframe").style.display = "none";
    $("report-pre").style.display = "block";
    $("report-pre").textContent = txt;
  }
};

$("download-report-btn").onclick = () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  const seq = $("report-seq").value.trim();
  const fmt = $("report-fmt").value;
  window.location = "/api/report?download=1&state_dir=" + encodeURIComponent(STATE.state_dir) + "&format=" + encodeURIComponent(fmt) + (seq ? "&seq=" + encodeURIComponent(seq) : "");
};

$("export-bundle-btn").onclick = () => {
  if (!STATE || !STATE.initialized) return toast("Load an initialized state first", true);
  window.location = "/api/bundle?state_dir=" + encodeURIComponent(STATE.state_dir);
};

$("verify-bundle-btn").onclick = async () => {
  const file = $("bundle-file-input").files[0];
  if (!file) return toast("Choose a .tar bundle file first", true);
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  try {
    const res = await apiPost("/api/verify-bundle", {
      bundle_b64: btoa(bin),
      expect_fingerprint: $("bundle-fp-input").value.trim(),
    });
    $("bundle-verify-out").textContent = JSON.stringify(res, null, 2);
    toast(res.ok ? "Bundle verified" : "Bundle verification failed", !res.ok);
  } catch (e) { toast(e.message, true); }
};

if (DEFAULT_SD) $("state-dir-input").value = DEFAULT_SD;
refreshState();
</script>
</body>
</html>
"""

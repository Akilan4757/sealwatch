"""Command-line interface for baseline, scan, and local verification commands."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tarfile
import time
from collections.abc import Sequence
from pathlib import Path

from sealwatch import (
    __version__,
    anchor,
    baseline,
    bundle,
    chain,
    config,
    diff,
    report,
    risk,
    scanner,
    signing,
    store,
)
from sealwatch import (
    alert as alert_module,
)
from sealwatch.canon import (
    b64_to_path,
    canonical_json,
    display_path,
    display_text,
    parse_json,
    path_to_b64,
    read_bounded_file,
)
from sealwatch.errors import UsageError
from sealwatch.verify import VerifyIssue, VerifyResult, verify_state


class SealWatchParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = SealWatchParser(prog="sealwatch", description="Tamper-evident file integrity monitoring")
    parser.add_argument("--version", action="version", version=f"sealwatch {__version__}")
    commands = parser.add_subparsers(dest="command", parser_class=SealWatchParser)

    init_parser = commands.add_parser("init", help="create a signed baseline for a directory")
    init_parser.add_argument("root", help="directory to monitor")
    init_parser.add_argument("--state-dir", type=Path)
    init_parser.add_argument("--unattended", action="store_true", help="write an unencrypted key")
    init_parser.add_argument("--passphrase-fd", type=int)
    init_parser.add_argument("--anchor", action="append", default=[])
    init_parser.add_argument("--ignore-prefix", action="append", default=[])
    init_parser.add_argument("--preset", choices=("common-junk",))
    init_parser.add_argument("--one-file-system", action="store_true")

    scan_parser = commands.add_parser("scan", help="compare the directory with its baseline")
    scan_parser.add_argument("--state-dir", type=Path, required=True)
    scan_parser.add_argument("--json", action="store_true", dest="as_json")
    scan_parser.add_argument("--quiet", action="store_true")
    scan_parser.add_argument("--passphrase-fd", type=int)

    verify_parser = commands.add_parser("verify", help="verify the local signed history")
    verify_parser.add_argument("--state-dir", type=Path, required=True)
    verify_parser.add_argument("--json", action="store_true", dest="as_json")
    verify_parser.add_argument("--pubkey", type=Path, help="public key to verify with (default: state key)")
    verify_parser.add_argument("--anchors", type=Path)

    accept_parser = commands.add_parser("accept", help="accept reviewed findings into a new baseline")
    accept_parser.add_argument("--state-dir", type=Path, required=True)
    accept_parser.add_argument("--seq", type=int, required=True)
    accept_parser.add_argument("--path", action="append", default=[])
    accept_parser.add_argument("--all", action="store_true")
    accept_parser.add_argument("--passphrase-fd", type=int)

    reconfigure_parser = commands.add_parser("reconfigure", help="create a signed baseline with new scan options")
    reconfigure_parser.add_argument("--state-dir", type=Path, required=True)
    reconfigure_parser.add_argument("--ignore-prefix", action="append")
    reconfigure_parser.add_argument("--one-file-system", action="store_true", default=None)
    reconfigure_parser.add_argument("--anchor", action="append")
    reconfigure_parser.add_argument("--clear-anchors", action="store_true")
    reconfigure_parser.add_argument("--passphrase-fd", type=int)

    recover_parser = commands.add_parser("recover", help="preserve and seal incomplete log tail")
    recover_parser.add_argument("--state-dir", type=Path, required=True)
    recover_parser.add_argument("--passphrase-fd", type=int)

    report_parser = commands.add_parser("report", help="render a stored scan report")
    report_parser.add_argument("--state-dir", type=Path, required=True)
    report_parser.add_argument("--seq", type=int)
    report_parser.add_argument("--format", choices=("terminal", "md", "html", "json"), default="terminal")

    export_parser = commands.add_parser("export-bundle", help="export public verification artifacts")
    export_parser.add_argument("output", type=Path)
    export_parser.add_argument("--state-dir", type=Path, required=True)

    verify_bundle_parser = commands.add_parser("verify-bundle", help="verify an offline archive")
    verify_bundle_parser.add_argument("bundle", type=Path)
    verify_bundle_parser.add_argument("--expect-fingerprint")

    keyinfo_parser = commands.add_parser("keyinfo", help="display public-key fingerprint")
    keyinfo_parser.add_argument("--state-dir", type=Path, required=True)

    dash_parser = commands.add_parser("dashboard", help="launch local interactive web dashboard")
    dash_parser.add_argument("--state-dir", type=Path)
    dash_parser.add_argument("--host", default="127.0.0.1")
    dash_parser.add_argument("--port", type=int, default=8765)
    dash_parser.add_argument("--no-browser", action="store_true")
    return parser


def _state_dir_for_init(root: str, requested: Path | None) -> Path:
    if requested is not None:
        return requested
    name = Path(root).resolve().name
    return store.default_state_root(name)


def _init(args: argparse.Namespace) -> int:
    anchor_options = _parse_anchor_options(args.anchor)
    ignore_rules = [{"kind": "prefix", "value": value} for value in args.ignore_prefix]
    if args.preset == "common-junk":
        ignore_rules.extend(
            {"kind": "prefix", "value": value}
            for value in (".git/", "node_modules/", "__pycache__/", ".cache/")
        )
    ignore_rules = list({rule["value"]: rule for rule in ignore_rules}.values())
    state_dir = _state_dir_for_init(args.root, args.state_dir)
    root = os.fsencode(os.path.abspath(args.root))
    root_real = Path(os.fsdecode(root)).resolve()
    state_real = state_dir.resolve()
    try:
        if os.path.commonpath((root_real, state_real)) == str(root_real):
            raise ValueError("state directory must not be inside the monitored root")
    except ValueError as exc:
        if "state directory" in str(exc):
            raise
    observed = scanner.scan(
        root,
        ignore=ignore_rules,
        one_file_system=args.one_file_system,
    )
    if observed.unverified or observed.unstable:
        _render_scan(None, observed, as_json=False, quiet=False, ignore_rules=[])
        return 3

    if args.passphrase_fd is not None and args.unattended:
        raise ValueError("choose either --passphrase-fd or --unattended")
    if args.unattended:
        password = None
    elif args.passphrase_fd is not None:
        password = signing.read_passphrase_fd(args.passphrase_fd)
    else:
        password = signing.prompt_passphrase()
        confirmation = signing.prompt_passphrase("Repeat signing-key passphrase: ")
        if password != confirmation:
            raise ValueError("passphrases did not match")

    paths = store.initialize(state_dir)
    private, public = signing.generate_key(
        paths.keys / "signing.key", paths.keys / "signing.pub", password
    )
    host_id = (paths.root / "host_id").read_text(encoding="ascii").strip()
    options = {
        "one_file_system": args.one_file_system,
        "ignore": ignore_rules,
        "anchors": anchor_options,
        "risk": {"upload_dirs": [], "config_globs": []},
    }
    header, baseline_hash = baseline.create_baseline(
        paths.root,
        observed.records,
        options,
        root_b64=path_to_b64(root),
        host_id=host_id,
        private_key=private,
    )
    host_root = path_to_b64(root)
    anchor_failed = _commit_event(
        paths.root,
        "init",
        header["baseline_seq"],
        baseline_hash,
        header["host_id"],
        host_root,
        header["key_fp"],
        private,
        [],
        [],
        [],
        {"added": 0, "deleted": 0, "modified": 0, "meta": 0, "moved": 0,
         "unverified": 0, "unstable": 0, "ignored": observed.ignored_count},
        None,
        ignore_rules=header["options"]["ignore"],
        anchor_options=anchor_options,
    )
    print(f"Created baseline {header['baseline_seq']} for {display_path(root)}")
    print(f"Public-key fingerprint: {signing.grouped_fingerprint(public)}")
    print(f"Baseline SHA-256: {baseline_hash}")
    if not anchor_options:
        print("WARNING: no off-host anchor is configured; log-tail rollback is not detected.")
    return 3 if anchor_failed else 0


def _parse_anchor_options(values: list[str]) -> list[dict[str, str]]:
    options = []
    for value in values:
        if value.startswith("file:") and len(value) > len("file:"):
            path = value[len("file:") :]
            if not Path(path).is_absolute():
                raise ValueError("file anchor path must be absolute")
            options.append({"type": "file", "path": path})
        elif value.startswith("email:") and len(value) > len("email:"):
            options.append({"type": "email", "to": value[len("email:") :]})
        else:
            raise ValueError("anchor destinations must be file:<path> or email:<address>")
    return options


def _anchor_channels(options: list[dict[str, str]], state_dir: Path):
    channels = []
    smtp = None
    for option in options:
        if option.get("type") == "file" and option.get("path"):
            channels.append(anchor.FileChannel(option["path"]))
        elif option.get("type") == "email" and option.get("to"):
            if smtp is None:
                smtp = config.smtp_settings(state_dir)
            channels.append(
                anchor.EmailChannel(
                    smtp["host"],
                    smtp["port"],
                    smtp["sender"],
                    option["to"],
                    username=smtp["username"],
                    password=smtp["password"],
                    implicit_tls=smtp["implicit_tls"],
                )
            )
        else:
            raise ValueError("invalid anchor channel configuration")
    return channels


def _latest_seq(state_dir: Path) -> int:
    header_paths = sorted((state_dir / "baselines").glob("*.header.json"))
    if not header_paths:
        raise store.StoreError("no baseline exists; run `sealwatch init` first")
    try:
        return int(header_paths[-1].name.split(".", 1)[0])
    except ValueError as exc:
        raise store.StoreError("invalid baseline filename") from exc


def _verify_configured(
    state_dir: Path,
    public_key,
    *,
    extra_anchor: Path | None = None,
) -> VerifyResult:
    base_result = verify_state(state_dir, public_key)
    issues = list(base_result.issues)
    try:
        latest = _latest_seq(state_dir)
        header, _, _ = baseline.load_baseline(state_dir, latest, public_key)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return VerifyResult(base_result.entries_checked, issues + [VerifyIssue("V009", str(exc))])
    options = header.get("options")
    anchor_options = options.get("anchors", []) if isinstance(options, dict) else None
    if not isinstance(anchor_options, list):
        return VerifyResult(
            base_result.entries_checked,
            issues + [VerifyIssue("V009", "Signed baseline anchor options are malformed")],
        )
    paths = []
    for option in anchor_options:
        if not isinstance(option, dict):
            return VerifyResult(
                base_result.entries_checked,
                issues + [VerifyIssue("V009", "Signed baseline anchor option is malformed")],
            )
        if option.get("type") == "file":
            path_value = option.get("path")
            if not isinstance(path_value, str) or not Path(path_value).is_absolute():
                return VerifyResult(
                    base_result.entries_checked,
                    issues + [VerifyIssue("V009", "Signed file anchor destination is invalid")],
                )
            paths.append(Path(path_value))
    if extra_anchor is not None:
        paths.append(extra_anchor)
    sent_path = state_dir / "anchors" / "sent.jsonl"
    pending_path = state_dir / "anchors" / "pending.jsonl"
    no_sent_anchors = not sent_path.exists() or sent_path.stat().st_size == 0
    has_pending_anchors = pending_path.exists() and pending_path.stat().st_size > 0
    known: set[str] = set()
    for path in paths:
        normalized = os.path.normcase(str(path))
        if normalized in known:
            continue
        known.add(normalized)
        if path != extra_anchor and not path.exists() and no_sent_anchors and has_pending_anchors:
            continue
        result = verify_state(state_dir, public_key, anchors_path=path)
        issues.extend(issue for issue in result.issues if issue.code in {"V012", "V013", "V014"})
    return VerifyResult(base_result.entries_checked, issues, base_result.incomplete_trailing)


def _commit_event(
    state_dir: Path,
    event: str,
    baseline_seq: int,
    baseline_hash: str,
    host_id: str,
    root_b64: str,
    key_fp: str,
    private_key,
    findings: list[dict],
    unverified: list[dict],
    unstable: list[dict],
    summary: dict[str, int],
    previous: dict | None,
    *,
    ignore_rules: list[dict[str, str]],
    anchor_options: list[dict[str, str]],
) -> bool:
    log_path = state_dir / "log" / "sealwatch.log"
    prior_records, incomplete = chain.read_log(log_path) if log_path.exists() else ([], False)
    if incomplete:
        raise chain.ChainError("log ends with an incomplete record; use explicit recovery")
    if previous is not None and (not prior_records or prior_records[-1] != previous):
        raise chain.ChainError("previous log record changed while operation was in progress")
    previous = prior_records[-1] if prior_records else None
    next_seq = 1 if previous is None else previous["entry"]["seq"] + 1
    finding_obj = {
        "seq": next_seq,
        "baseline_seq": baseline_seq,
        "findings": findings,
        "unverified": unverified,
        "unstable": unstable,
        "ignored": {"count": summary.get("ignored", 0), "rules": ignore_rules},
    }
    finding_bytes = canonical_json(finding_obj)
    findings_digest = hashlib.sha256(finding_bytes).hexdigest()
    entry = chain.build_entry(
        event,
        baseline_hash,
        findings_digest,
        {key: value for key, value in summary.items() if key != "ignored"},
        previous,
        host_id=host_id,
        root_b64=root_b64,
        key_fp=key_fp,
    )
    sealed = chain.seal(entry, private_key)
    findings_path = state_dir / "findings" / f"{next_seq:06d}.json"
    if findings_path.exists():
        raise store.StoreError(f"findings file already exists for sequence {next_seq}")
    if len(finding_bytes) > 64 * 1024 * 1024:
        raise store.StoreError("findings file exceeds size limit")
    store.atomic_write(findings_path, finding_bytes)
    chain.append(log_path, sealed)
    try:
        if not anchor_options:
            return False
        anchor.queue_pending(state_dir, anchor.make_anchor(sealed))
        channels = _anchor_channels(anchor_options, state_dir)
        if channels:
            return anchor.deliver_pending(state_dir, channels) > 0
    except (OSError, ValueError):
        return True
    return False


def _render_scan(findings, observed, *, as_json: bool, quiet: bool, ignore_rules=None) -> None:
    rules = ignore_rules or []
    if as_json:
        body = {
            "findings": findings or [],
            "unverified": observed.unverified,
            "unstable": [{"path_b64": path} for path in observed.unstable],
            "ignored": {"count": observed.ignored_count, "rules": rules},
        }
        print(canonical_json(body).decode("ascii"))
        return
    if quiet:
        return
    for item in findings or []:
        raw = b64_to_path(item["path_b64"])
        print(f"{item['kind'].capitalize()}: {display_path(raw)}")
    for item in observed.unverified:
        print(
            f"Unverified: {display_path(b64_to_path(item['path_b64']))} "
            f"({display_text(item['reason'])})"
        )
    for path in observed.unstable:
        print(f"Unstable: {display_path(b64_to_path(path))}")
    print(f"Ignored paths: {observed.ignored_count}; rules: {rules}")
    if not findings and not observed.unverified and not observed.unstable:
        print("No changes detected.")


def _scan(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    with store.locked(state_dir):
        store.check_permissions(state_dir, state_dir / "keys" / "signing.key")
        seq = _latest_seq(state_dir)
        public = signing.load_public(state_dir / "keys" / "signing.pub")
        integrity = _verify_configured(state_dir, public)
        if not integrity.ok:
            raise chain.ChainError("existing history failed verification; refusing to append")
        private_path = state_dir / "keys" / "signing.key"
        if args.passphrase_fd is not None:
            private = signing.load_private(
                private_path, signing.read_passphrase_fd(args.passphrase_fd)
            )
        else:
            try:
                private = signing.load_private(private_path)
            except ValueError:
                private = signing.load_private(private_path, signing.prompt_passphrase())
        header, baseline_records, baseline_hash = baseline.load_baseline(state_dir, seq, public)
        root = os.fsdecode(b64_to_path(header["root_b64"]))
        observed = scanner.scan(
            root,
            ignore=header["options"]["ignore"],
            one_file_system=header["options"]["one_file_system"],
        )
        findings = diff.compare_records(baseline_records, observed.records)
        findings = risk.classify_findings(findings, header["options"])
        logs, incomplete = chain.read_log(state_dir / "log" / "sealwatch.log")
        if incomplete:
            raise chain.ChainError("log ends with an incomplete record; use explicit recovery")
        summary = {
            "added": sum(item["kind"] == "added" for item in findings),
            "deleted": sum(item["kind"] == "deleted" for item in findings),
            "modified": sum(item["kind"] == "modified" for item in findings),
            "meta": sum(item["kind"] == "meta" for item in findings),
            "moved": sum(item["kind"] == "moved" for item in findings),
            "unverified": len(observed.unverified),
            "unstable": len(observed.unstable),
            "ignored": observed.ignored_count,
        }
        anchor_failed = _commit_event(
            state_dir,
            "scan",
            seq,
            baseline_hash,
            header["host_id"],
            header["root_b64"],
            header["key_fp"],
            private,
            findings,
            observed.unverified,
            [{"path_b64": path} for path in observed.unstable],
            summary,
            logs[-1] if logs else None,
            ignore_rules=header["options"]["ignore"],
            anchor_options=header["options"]["anchors"],
        )
    _render_scan(
        findings,
        observed,
        as_json=args.as_json,
        quiet=args.quiet,
        ignore_rules=header["options"]["ignore"],
    )
    exit_code = 3 if observed.unverified or observed.unstable or anchor_failed else 1 if findings else 0
    try:
        alert_options = config.load_config(state_dir).get("alerts", {})
        recipient = alert_options.get("to") if isinstance(alert_options, dict) else None
        if exit_code != 0 and recipient:
            smtp = config.smtp_settings(state_dir)
            body = report.render_terminal(
                {
                    "findings": findings,
                    "unverified": observed.unverified,
                    "unstable": [{"path_b64": path} for path in observed.unstable],
                    "ignored": {"count": observed.ignored_count, "rules": header["options"]["ignore"]},
                }
            )
            alert_module.send_alert(
                state_dir,
                host=smtp["host"],
                port=smtp["port"],
                sender=smtp["sender"],
                recipient=recipient,
                subject=f"[SealWatch] scan findings for {header['host_id'][:8]}",
                body=body,
                username=smtp["username"],
                password=smtp["password"],
            )
    except (OSError, ValueError, RuntimeError):
        return 3
    return exit_code


def _verify(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    try:
        store.check_permissions(state_dir)
        public = signing.load_public(args.pubkey or (state_dir / "keys" / "signing.pub"))
        result = _verify_configured(state_dir, public, extra_anchor=args.anchors)
    except (OSError, ValueError, TypeError, RuntimeError, store.StoreError) as exc:
        print(f"sealwatch verify: {display_text(str(exc))}", file=sys.stderr)
        return 2
    if args.as_json:
        print(canonical_json(result.to_dict()).decode("ascii"))
    else:
        for issue in result.issues:
            where = f" (seq {issue.seq})" if issue.seq is not None else ""
            print(f"{issue.code}{where}: {display_text(issue.message)}")
        if result.ok:
            print(f"Verified {result.entries_checked} signed log entries.")
    return result.exit_code


def _unlock_private(state_dir: Path, passphrase_fd: int | None):
    private_path = state_dir / "keys" / "signing.key"
    if passphrase_fd is not None:
        return signing.load_private(private_path, signing.read_passphrase_fd(passphrase_fd))
    try:
        return signing.load_private(private_path)
    except ValueError:
        return signing.load_private(private_path, signing.prompt_passphrase())


def _accept(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    with store.locked(state_dir):
        store.check_permissions(state_dir, state_dir / "keys" / "signing.key")
        public = signing.load_public(state_dir / "keys" / "signing.pub")
        integrity = _verify_configured(state_dir, public)
        if not integrity.ok:
            raise chain.ChainError("history verification failed; refusing to accept findings")
        private = _unlock_private(state_dir, args.passphrase_fd)
        latest_seq = _latest_seq(state_dir)
        old_header, old_records, _ = baseline.load_baseline(state_dir, latest_seq, public)
        findings_path = state_dir / "findings" / f"{args.seq:06d}.json"
        log_entries, incomplete = chain.read_log(state_dir / "log" / "sealwatch.log")
        if incomplete or args.seq < 1 or args.seq > len(log_entries):
            raise ValueError("requested scan sequence is not in the verified log")
        if log_entries[args.seq - 1]["entry"].get("event") != "scan":
            raise ValueError("accept can select findings only from a scan event")
        findings_obj = parse_json(read_bounded_file(findings_path, 64 * 1024 * 1024), max_len=64 * 1024 * 1024)
        findings = findings_obj.get("findings")
        if not isinstance(findings, list):
            raise TypeError("findings file has no findings array")
        if args.all and args.path:
            raise ValueError("use either --all or --path, not both")
        selected = set(args.path)
        if not args.all and not selected:
            raise ValueError("select findings with --path or --all")
        selected_paths = {os.fsencode(value) for value in selected}
        matching = [
            finding for finding in findings
            if args.all
            or b64_to_path(finding["path_b64"]) in selected_paths
            or finding["path_b64"] in selected
        ]
        if not matching:
            raise ValueError("no findings matched the requested selection")
        if not args.all and len(matching) != len(selected_paths):
            raise ValueError("one or more selected paths do not match findings")
        records_by_path = {b64_to_path(item["path_b64"]): item for item in old_records}
        for finding in matching:
            kind = finding["kind"]
            if kind == "moved":
                records_by_path.pop(b64_to_path(finding["from_path_b64"]), None)
                observed = finding.get("after")
                if observed:
                    records_by_path[b64_to_path(observed["path_b64"])] = observed
            elif kind == "deleted":
                records_by_path.pop(b64_to_path(finding["path_b64"]), None)
            elif finding.get("after") is not None:
                observed = finding["after"]
                records_by_path[b64_to_path(observed["path_b64"])] = observed
        accepted_digest = hashlib.sha256(canonical_json(matching)).hexdigest()
        latest_log, incomplete = chain.read_log(state_dir / "log" / "sealwatch.log")
        if incomplete:
            raise chain.ChainError("log has incomplete trailing data")
        new_header, new_hash = baseline.create_baseline(
            state_dir,
            list(records_by_path.values()),
            old_header["options"],
            root_b64=old_header["root_b64"],
            host_id=old_header["host_id"],
            private_key=private,
            prev_header=old_header,
        )
        summary = {
            "added": 0, "deleted": 0, "modified": 0, "meta": 0, "moved": 0,
            "unverified": 0, "unstable": 0,
            "accepted_findings_digest": accepted_digest,
        }
        anchor_failed = _commit_event(
            state_dir, "accept", new_header["baseline_seq"], new_hash,
            old_header["host_id"], old_header["root_b64"], old_header["key_fp"], private,
            matching, [], [], summary, latest_log[-1] if latest_log else None,
            ignore_rules=old_header["options"]["ignore"],
            anchor_options=old_header["options"]["anchors"],
        )
    print(f"Accepted {len(matching)} finding(s) into baseline {new_header['baseline_seq']}.")
    print("This changes what future scans treat as normal; review the accepted paths.")
    return 3 if anchor_failed else 0


def _reconfigure(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    with store.locked(state_dir):
        store.check_permissions(state_dir, state_dir / "keys" / "signing.key")
        public = signing.load_public(state_dir / "keys" / "signing.pub")
        integrity = _verify_configured(state_dir, public)
        if not integrity.ok:
            raise chain.ChainError("history verification failed; refusing reconfiguration")
        private = _unlock_private(state_dir, args.passphrase_fd)
        seq = _latest_seq(state_dir)
        old_header, _, _ = baseline.load_baseline(state_dir, seq, public)
        options = dict(old_header["options"])
        if args.ignore_prefix is not None:
            options["ignore"] = [{"kind": "prefix", "value": value} for value in args.ignore_prefix]
        if args.one_file_system is not None:
            options["one_file_system"] = args.one_file_system
        if args.clear_anchors:
            options["anchors"] = _parse_anchor_options(args.anchor or [])
        elif args.anchor:
            options["anchors"] = list(
                { (item["type"], item.get("path", item.get("to"))): item
                  for item in [*options["anchors"], *_parse_anchor_options(args.anchor)] }.values()
            )
        current = scanner.scan(
            b64_to_path(old_header["root_b64"]),
            ignore=options["ignore"],
            one_file_system=options["one_file_system"],
        )
        if current.unverified or current.unstable:
            raise ValueError("cannot reconfigure from an incomplete or unstable scan")
        logs, incomplete = chain.read_log(state_dir / "log" / "sealwatch.log")
        if incomplete:
            raise chain.ChainError("log has incomplete trailing data")
        header, digest = baseline.create_baseline(
            state_dir, current.records, options,
            root_b64=old_header["root_b64"], host_id=old_header["host_id"],
            private_key=private, prev_header=old_header,
        )
        anchor_failed = _commit_event(
            state_dir, "reconfigure", header["baseline_seq"], digest,
            header["host_id"], header["root_b64"], header["key_fp"], private,
            [], [], [], {"added": 0, "deleted": 0, "modified": 0, "meta": 0,
                         "moved": 0, "unverified": 0, "unstable": 0},
            logs[-1] if logs else None, ignore_rules=options["ignore"],
            anchor_options=options["anchors"],
        )
    print(f"Reconfigured signed options in baseline {header['baseline_seq']}.")
    return 3 if anchor_failed else 0


def _recover(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    with store.locked(state_dir):
        store.check_permissions(state_dir, state_dir / "keys" / "signing.key")
        log_path = state_dir / "log" / "sealwatch.log"
        data = read_bounded_file(log_path, chain.MAX_LOG_BYTES)
        complete_end = data.rfind(b"\n") + 1
        fragment = data[complete_end:]
        if not fragment:
            # If the tail is newline-terminated but malformed, preserve that final line.
            lines = data.splitlines(keepends=True)
            if not lines:
                raise chain.ChainError("log has no recoverable tail")
            try:
                parsed = parse_json(lines[-1].rstrip(b"\r\n"))
            except (ValueError, TypeError):
                fragment = lines[-1]
                complete_end = len(data) - len(fragment)
            else:
                if not isinstance(parsed, dict):
                    fragment = lines[-1]
                    complete_end = len(data) - len(fragment)
                else:
                    raise chain.ChainError("log has no incomplete or malformed final record")
        prefix_path = state_dir / "log" / ".recover-prefix.tmp"
        store.atomic_write(prefix_path, data[:complete_end])
        prior, prefix_partial = chain.read_log(prefix_path)
        if prefix_partial:
            raise chain.ChainError("recovery prefix unexpectedly remains incomplete")
        public = signing.load_public(state_dir / "keys" / "signing.pub")
        latest = _latest_seq(state_dir)
        header, _baseline_records, baseline_hash = baseline.load_baseline(state_dir, latest, public)
        if prior:
            result_state = verify_state(state_dir, public, log_path=prefix_path)
            for option in header["options"].get("anchors", []):
                if option.get("type") == "file":
                    anchored_state = verify_state(
                        state_dir,
                        public,
                        log_path=prefix_path,
                        anchors_path=option["path"],
                    )
                    result_state = VerifyResult(
                        result_state.entries_checked,
                        result_state.issues
                        + [
                            issue
                            for issue in anchored_state.issues
                            if issue.code in {"V012", "V013", "V014"}
                        ],
                        result_state.incomplete_trailing,
                    )
            if not result_state.ok:
                prefix_path.unlink(missing_ok=True)
                raise chain.ChainError("valid log prefix failed verification; refusing recovery")
        prefix_path.unlink(missing_ok=True)
        private = _unlock_private(state_dir, args.passphrase_fd)
        fragment_hash = hashlib.sha256(fragment).hexdigest()
        fragment_path = state_dir / "log" / f"incomplete-{time.time_ns()}.fragment"
        if fragment_path.exists():
            raise store.StoreError("recovery fragment destination already exists")
        store.atomic_write(fragment_path, fragment)
        store.atomic_write(log_path, data[:complete_end])
        previous = prior[-1] if prior else None
        summary = {
            "added": 0, "deleted": 0, "modified": 0, "meta": 0, "moved": 0,
            "unverified": 0, "unstable": 0, "fragment_sha256": fragment_hash,
        }
        anchor_failed = _commit_event(
            state_dir, "recover", latest, baseline_hash,
            header["host_id"], header["root_b64"], header["key_fp"], private,
            [{"kind": "recover", "fragment_sha256": fragment_hash}], [], [], summary,
            previous, ignore_rules=header["options"]["ignore"],
            anchor_options=header["options"]["anchors"],
        )
    print(f"Preserved incomplete log tail as {fragment_path.name} (sha256 {fragment_hash}).")
    return 3 if anchor_failed else 0


def _report(args: argparse.Namespace) -> int:
    state_dir = args.state_dir
    public = signing.load_public(state_dir / "keys" / "signing.pub")
    verification = _verify_configured(state_dir, public)
    if not verification.ok:
        print("sealwatch report: refusing to render unverified state", file=sys.stderr)
        return verification.exit_code
    seq = args.seq or verification.entries_checked
    findings_path = state_dir / "findings" / f"{seq:06d}.json"
    document = parse_json(read_bounded_file(findings_path, 64 * 1024 * 1024), max_len=64 * 1024 * 1024)
    renderers = {
        "terminal": report.render_terminal,
        "md": report.render_markdown,
        "html": report.render_html,
        "json": report.render_json,
    }
    print(renderers[args.format](document), end="\n" if args.format == "json" else "")
    return 0


def _export_bundle(args: argparse.Namespace) -> int:
    bundle.export_bundle(args.state_dir, args.output)
    print(f"Exported verification bundle to {args.output}")
    return 0


def _verify_bundle(args: argparse.Namespace) -> int:
    result = bundle.verify_bundle(args.bundle, expect_fingerprint=args.expect_fingerprint)
    if result.ok:
        print(f"Verified {result.entries_checked} entries in offline bundle.")
    else:
        for issue in result.issues:
            print(f"{issue.code}: {display_text(issue.message)}")
    return result.exit_code


def _keyinfo(args: argparse.Namespace) -> int:
    public = signing.load_public(args.state_dir / "keys" / "signing.pub")
    print(f"Ed25519 public-key fingerprint: {signing.grouped_fingerprint(public)}")
    print("Record this fingerprint out of band and compare it when verifying a bundle.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except UsageError as exc:
        parser.print_usage(sys.stderr)
        print(f"sealwatch: error: {exc}", file=sys.stderr)
        return 64
    if args.command is None:
        build_parser().print_help()
        return 0
    try:
        if args.command == "init":
            return _init(args)
        if args.command == "scan":
            return _scan(args)
        if args.command == "verify":
            return _verify(args)
        if args.command == "accept":
            return _accept(args)
        if args.command == "reconfigure":
            return _reconfigure(args)
        if args.command == "recover":
            return _recover(args)
        if args.command == "report":
            return _report(args)
        if args.command == "export-bundle":
            return _export_bundle(args)
        if args.command == "verify-bundle":
            return _verify_bundle(args)
        if args.command == "keyinfo":
            return _keyinfo(args)
        if args.command == "dashboard":
            from sealwatch import dashboard

            return dashboard.serve_dashboard(
                args.state_dir,
                host=args.host,
                port=args.port,
                open_browser=not args.no_browser,
            )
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
        print(f"sealwatch: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

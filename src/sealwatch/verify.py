"""Offline verification of signed log chains and their referenced artifacts."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sealwatch import anchor as anchor_module
from sealwatch import baseline, chain, signing
from sealwatch.canon import canonical_json, parse_json, read_bounded_file

_HASH = re.compile(r"^[0-9a-f]{64}$")
MAX_FINDINGS_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class VerifyIssue:
    code: str
    message: str
    seq: int | None = None


@dataclass(frozen=True)
class VerifyResult:
    entries_checked: int
    issues: list[VerifyIssue]
    incomplete_trailing: bool = False

    @property
    def ok(self) -> bool:
        return not self.issues

    @property
    def exit_code(self) -> int:
        if any(issue.code == "V011" for issue in self.issues):
            return 3
        return 0 if self.ok else 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries_checked": self.entries_checked,
            "incomplete_trailing": self.incomplete_trailing,
            "exit_code": self.exit_code,
            "issues": [
                {"code": item.code, "message": item.message, "seq": item.seq}
                for item in self.issues
            ],
        }


def _seq(value: Any) -> int | None:
    entry = value.get("entry") if isinstance(value, dict) else None
    seq = entry.get("seq") if isinstance(entry, dict) else None
    return seq if isinstance(seq, int) and not isinstance(seq, bool) else None


def verify_state(
    state_dir: str | Path,
    public_key: Ed25519PublicKey,
    *,
    log_path: str | Path | None = None,
    anchors_path: str | Path | None = None,
) -> VerifyResult:
    """Check every log link/signature and referenced baseline/findings artifact."""
    issues: list[VerifyIssue] = []
    log_path = Path(log_path) if log_path is not None else Path(state_dir) / "log" / "sealwatch.log"
    try:
        records, incomplete = chain.read_log(log_path)
    except (OSError, ValueError) as exc:
        return VerifyResult(0, [VerifyIssue("V001", f"Cannot read signed log: {exc}")])
    if not records and not incomplete:
        return VerifyResult(0, [VerifyIssue("V003", "Log is empty; expected sequence 1")])
    previous_hash = chain.ZERO_HASH
    previous_seq = 0
    first_host: str | None = None
    first_root: str | None = None
    key_fp = signing.fingerprint(public_key)
    for record in records:
        seq = _seq(record)
        entry = record.get("entry") if isinstance(record, dict) else None
        entry_hash = record.get("entry_hash") if isinstance(record, dict) else None
        signature = record.get("sig_b64") if isinstance(record, dict) else None
        if (
            not isinstance(entry, dict)
            or not isinstance(entry_hash, str)
            or not _HASH.fullmatch(entry_hash)
            or not isinstance(signature, str)
        ):
            issues.append(VerifyIssue("V001", "Log record is missing required fields", seq))
            continue
        if (
            not isinstance(entry.get("v"), int)
            or isinstance(entry.get("v"), bool)
            or entry.get("v") != 1
            or entry.get("alg") != "sha256"
        ):
            issues.append(VerifyIssue("V002", "Unsupported log version or hash algorithm", seq))
            continue
        required = {
            "v", "alg", "seq", "event", "claimed_time_ns", "prev_hash",
            "baseline_hash", "findings_digest", "host_id", "root_b64", "key_fp",
            "tool_version", "summary",
        }
        if not required.issubset(entry):
            issues.append(VerifyIssue("V001", "Entry is missing required fields", seq))
        event = entry.get("event")
        if not isinstance(event, str) or event not in {
            "init", "scan", "accept", "reconfigure", "recover"
        }:
            issues.append(VerifyIssue("V002", "Unsupported log event", seq))
        if not isinstance(entry.get("claimed_time_ns"), int) or isinstance(
            entry.get("claimed_time_ns"), bool
        ):
            issues.append(VerifyIssue("V001", "Entry claimed timestamp is invalid", seq))
        summary = entry.get("summary")
        if not isinstance(summary, dict) or any(
            not isinstance(value, int) or isinstance(value, bool) or value < 0
            for name, value in summary.items()
            if name not in {"accepted_findings_digest", "fragment_sha256"}
        ):
            issues.append(VerifyIssue("V001", "Entry summary is invalid", seq))
        elif any(
            not isinstance(summary.get(name), str) or not _HASH.fullmatch(summary[name])
            for name in ("accepted_findings_digest", "fragment_sha256")
            if name in summary
        ):
            issues.append(VerifyIssue("V001", "Entry summary digest is invalid", seq))
        if seq != previous_seq + 1:
            issues.append(VerifyIssue("V003", "Log sequence is discontinuous", seq))
        if entry.get("prev_hash") != previous_hash:
            issues.append(VerifyIssue("V004", "Previous-entry hash link does not match", seq))
        calculated = hashlib.sha256(canonical_json(entry)).hexdigest()
        if entry_hash != calculated:
            issues.append(VerifyIssue("V005", "Entry hash does not match canonical entry", seq))
        if calculated == entry_hash and not signing.verify(public_key, "entry", entry_hash, signature):
            issues.append(VerifyIssue("V006", "Entry signature is invalid", seq))
        if entry.get("key_fp") != key_fp:
            issues.append(VerifyIssue("V007", "Entry key fingerprint differs from supplied public key", seq))
        host_id, root_b64 = entry.get("host_id"), entry.get("root_b64")
        if first_host is None:
            first_host, first_root = host_id, root_b64
        elif host_id != first_host or root_b64 != first_root:
            issues.append(VerifyIssue("V008", "Host ID or monitored root changed within log", seq))

        baseline_hash = entry.get("baseline_hash")
        baseline_seq = None
        baseline_obj: tuple[dict[str, Any], list[dict[str, Any]], str] | None = None
        for header_path in sorted((Path(state_dir) / "baselines").glob("*.header.json")):
            try:
                header_data = read_bounded_file(header_path, baseline.MAX_BASELINE_HEADER_BYTES)
                candidate = int(header_path.name.split(".", 1)[0])
            except (OSError, ValueError):
                continue
            try:
                header = parse_json(header_data)
            except ValueError:
                continue
            if isinstance(header, dict) and hashlib.sha256(canonical_json(header)).hexdigest() == baseline_hash:
                baseline_seq = candidate
                break
        if baseline_seq is None:
            issues.append(VerifyIssue("V009", "Referenced baseline is missing or hash does not match", seq))
        else:
            try:
                baseline_obj = baseline.load_baseline(state_dir, baseline_seq, public_key)
                baseline_header = baseline_obj[0]
                if (
                    baseline_header.get("host_id") != entry.get("host_id")
                    or baseline_header.get("root_b64") != entry.get("root_b64")
                ):
                    issues.append(VerifyIssue("V008", "Entry host/root differs from referenced baseline", seq))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                issues.append(VerifyIssue("V009", f"Referenced baseline failed validation: {exc}", seq))

        findings_path = Path(state_dir) / "findings" / f"{seq:06d}.json" if seq else None
        try:
            findings_bytes = (
                read_bounded_file(findings_path, MAX_FINDINGS_BYTES)
                if findings_path is not None
                else b""
            )
            findings = parse_json(findings_bytes)
            if not isinstance(findings, dict) or canonical_json(findings) != findings_bytes:
                raise ValueError("findings file is not a canonical JSON object")
            if hashlib.sha256(findings_bytes).hexdigest() != entry.get("findings_digest"):
                raise ValueError("findings digest mismatch")
            if findings.get("seq") != seq:
                raise ValueError("findings sequence mismatch")
            if baseline_obj is not None and findings.get("baseline_seq") != baseline_seq:
                raise ValueError("findings baseline sequence mismatch")
        except (OSError, ValueError, TypeError) as exc:
            issues.append(VerifyIssue("V010", f"Findings file missing or invalid: {exc}", seq))

        previous_hash = entry_hash if isinstance(entry_hash, str) else previous_hash
        previous_seq = seq if isinstance(seq, int) else previous_seq

    if incomplete:
        issues.append(VerifyIssue("V011", "Log has an incomplete final record"))
    if anchors_path is not None:
        try:
            anchors = anchor_module.parse_anchor_file(anchors_path)
            for message in anchor_module.check_anchors(records, anchors):
                code, detail = message.split(": ", 1)
                issues.append(VerifyIssue(code, detail))
        except OSError as exc:
            issues.append(VerifyIssue("V012", f"Cannot read anchor file: {exc}"))
    return VerifyResult(len(records), issues, incomplete)

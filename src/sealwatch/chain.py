"""Signed, hash-chained log entries and bounded JSONL I/O."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sealwatch import __version__
from sealwatch.canon import b64_to_path, canonical_json, parse_json
from sealwatch.signing import sign
from sealwatch.store import append_line

ZERO_HASH = "0" * 64
MAX_LOG_LINE_BYTES = 1024 * 1024
MAX_LOG_BYTES = 1024 * 1024 * 1024
_EVENTS = {"init", "scan", "accept", "reconfigure", "recover"}
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_HOST_ID = re.compile(r"^[0-9a-f]{32}$")


class ChainError(ValueError):
    """A log entry cannot be constructed or serialized safely."""


def build_entry(
    event: str,
    baseline_hash: str,
    findings_digest: str,
    summary: dict[str, int],
    prev: dict[str, Any] | None,
    *,
    host_id: str,
    root_b64: str,
    key_fp: str,
    claimed_time_ns: int | None = None,
) -> dict[str, Any]:
    """Construct the signed entry payload binding baseline, findings, host and root."""
    if event not in _EVENTS:
        raise ChainError(f"unsupported log event: {event!r}")
    if not isinstance(baseline_hash, str) or not _HEX_64.fullmatch(baseline_hash):
        raise ChainError("baseline_hash must be 64 lowercase hexadecimal characters")
    if not isinstance(findings_digest, str) or not _HEX_64.fullmatch(findings_digest):
        raise ChainError("findings_digest must be 64 lowercase hexadecimal characters")
    if not isinstance(host_id, str) or not _HOST_ID.fullmatch(host_id):
        raise ChainError("host_id must be 32 lowercase hexadecimal characters")
    if not isinstance(key_fp, str) or not _HEX_64.fullmatch(key_fp):
        raise ChainError("key_fp must be 64 lowercase hexadecimal characters")
    try:
        b64_to_path(root_b64)
    except (TypeError, ValueError) as exc:
        raise ChainError("root_b64 is invalid") from exc
    if not isinstance(summary, dict) or any(
        not isinstance(name, str)
        or not (
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            or name == "accepted_findings_digest"
            and isinstance(value, str)
            and _HEX_64.fullmatch(value)
            or name == "fragment_sha256"
            and isinstance(value, str)
            and _HEX_64.fullmatch(value)
        )
        for name, value in summary.items()
    ):
        raise ChainError("summary must map names to non-negative integers")
    if prev is None:
        seq, previous_hash = 1, ZERO_HASH
    else:
        previous_entry = prev.get("entry")
        previous_seq = previous_entry.get("seq") if isinstance(previous_entry, dict) else None
        previous_hash = prev.get("entry_hash")
        if not isinstance(previous_seq, int) or isinstance(previous_seq, bool) or previous_seq < 1:
            raise ChainError("previous entry sequence is invalid")
        if not isinstance(previous_hash, str) or not _HEX_64.fullmatch(previous_hash):
            raise ChainError("previous entry hash is invalid")
        seq = previous_seq + 1
    return {
        "v": 1,
        "alg": "sha256",
        "seq": seq,
        "event": event,
        "claimed_time_ns": time.time_ns() if claimed_time_ns is None else claimed_time_ns,
        "prev_hash": previous_hash,
        "baseline_hash": baseline_hash,
        "findings_digest": findings_digest,
        "host_id": host_id,
        "root_b64": root_b64,
        "key_fp": key_fp,
        "tool_version": __version__,
        "summary": summary,
    }


def seal(entry: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Hash and sign a canonical entry, returning its enclosing log record."""
    entry_hash = hashlib.sha256(canonical_json(entry)).hexdigest()
    return {
        "entry": entry,
        "entry_hash": entry_hash,
        "sig_b64": sign(private_key, "entry", entry_hash),
    }


def append(log_path: str | os.PathLike[str], sealed_entry: dict[str, Any]) -> None:
    """Append one canonical signed record and fsync it."""
    line = canonical_json(sealed_entry) + b"\n"
    if len(line) > MAX_LOG_LINE_BYTES:
        raise ChainError("log entry exceeds line size limit")
    try:
        current_size = os.stat(log_path, follow_symlinks=False).st_size
    except FileNotFoundError:
        current_size = 0
    if current_size + len(line) > MAX_LOG_BYTES:
        raise ChainError("log file would exceed total size limit")
    append_line(log_path, line)


def read_log(path: str | os.PathLike[str]) -> tuple[list[dict[str, Any]], bool]:
    """Read JSONL entries; return a trailing-partial flag without auto-repair."""
    records: list[dict[str, Any]] = []
    incomplete_trailing = False
    log_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(log_path, flags)
    try:
        if os.fstat(fd).st_size > MAX_LOG_BYTES:
            raise ChainError("log file exceeds total size limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                line = stream.readline(MAX_LOG_LINE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_LOG_LINE_BYTES:
                    raise ChainError("log line exceeds size limit")
                if not line.endswith(b"\n"):
                    # Only a final unterminated record is classified as partial.
                    if stream.read(1):
                        raise ChainError("unterminated log line before end of file")
                    incomplete_trailing = True
                    break
                parsed = parse_json(line[:-1], max_len=MAX_LOG_LINE_BYTES)
                if not isinstance(parsed, dict):
                    raise ChainError("log line must be a JSON object")
                if canonical_json(parsed) != line[:-1]:
                    raise ChainError("log line is not canonical JSON")
                records.append(parsed)
    finally:
        os.close(fd)
    return records, incomplete_trailing

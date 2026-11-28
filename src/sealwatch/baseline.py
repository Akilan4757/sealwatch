"""Versioned signed baselines and verification of their content chain."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from sealwatch.canon import b64_to_path, canonical_json, parse_json, read_bounded_file
from sealwatch.signing import fingerprint, sign, verify

ZERO_HASH = "0" * 64
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_HOST_ID = re.compile(r"^[0-9a-f]{32}$")
MAX_BASELINE_RECORDS_BYTES = 1024 * 1024 * 1024
MAX_BASELINE_HEADER_BYTES = 1024 * 1024


class BaselineError(ValueError):
    """A baseline is malformed, incomplete, or cryptographically invalid."""


def _validate_options(options: Any) -> None:
    if not isinstance(options, dict):
        raise BaselineError("baseline options must be an object")
    if not isinstance(options.get("one_file_system"), bool):
        raise BaselineError("one_file_system option must be a boolean")
    for key in ("ignore", "anchors"):
        value = options.get(key)
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise BaselineError(f"baseline {key} option must be a list of objects")
    for rule in options["ignore"]:
        if rule.get("kind") not in {"prefix", "glob"} or not isinstance(rule.get("value"), str):
            raise BaselineError("baseline ignore rule is invalid")
    for channel in options["anchors"]:
        if channel.get("type") == "file":
            if not isinstance(channel.get("path"), str) or not os.path.isabs(channel["path"]):
                raise BaselineError("file anchor destination must be an absolute path")
        elif channel.get("type") == "email":
            if not isinstance(channel.get("to"), str) or not channel["to"]:
                raise BaselineError("email anchor recipient is invalid")
        else:
            raise BaselineError("baseline anchor channel type is unsupported")
    risk = options.get("risk")
    if not isinstance(risk, dict) or any(
        not isinstance(risk.get(key), list)
        or any(not isinstance(value, str) for value in risk[key])
        for key in ("upload_dirs", "config_globs")
    ):
        raise BaselineError("baseline risk options are invalid")


def _validate_header(header: Any, seq: int) -> None:
    if not isinstance(header, dict):
        raise BaselineError("baseline header must be a JSON object")
    if (
        not isinstance(header.get("baseline_seq"), int)
        or isinstance(header.get("baseline_seq"), bool)
        or header["baseline_seq"] != seq
    ):
        raise BaselineError("baseline sequence mismatch")
    if (
        not isinstance(header.get("v"), int)
        or isinstance(header.get("v"), bool)
        or header["v"] != 1
        or header.get("alg") != "sha256"
    ):
        raise BaselineError("baseline version or algorithm mismatch")
    if not isinstance(header.get("prev_baseline_hash"), str) or not _HEX_64.fullmatch(
        header["prev_baseline_hash"]
    ):
        raise BaselineError("previous baseline hash is invalid")
    if not isinstance(header.get("host_id"), str) or not _HOST_ID.fullmatch(header["host_id"]):
        raise BaselineError("baseline host ID is invalid")
    if not isinstance(header.get("root_b64"), str):
        raise BaselineError("baseline root path is invalid")
    try:
        root_bytes = b64_to_path(header["root_b64"])
    except (TypeError, ValueError) as exc:
        raise BaselineError("baseline root path is invalid") from exc
    if not root_bytes.startswith(b"/"):
        raise BaselineError("baseline root path must be absolute")
    if not isinstance(header.get("key_fp"), str) or not _HEX_64.fullmatch(header["key_fp"]):
        raise BaselineError("baseline key fingerprint is invalid")
    for name in ("claimed_time_ns", "count"):
        value = header.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise BaselineError(f"baseline {name} is invalid")
    if not isinstance(header.get("files_digest"), str) or not _HEX_64.fullmatch(
        header["files_digest"]
    ):
        raise BaselineError("baseline records digest is invalid")
    _validate_options(header.get("options"))


def _records_bytes(records: list[dict[str, Any]]) -> bytes:
    ordered = sorted(records, key=lambda item: b64_to_path(item["path_b64"]))
    paths = [b64_to_path(item["path_b64"]) for item in ordered]
    if len(paths) != len(set(paths)):
        raise BaselineError("baseline records contain duplicate paths")
    return b"".join(canonical_json(record) + b"\n" for record in ordered)


def _seq_paths(state_dir: str | os.PathLike[str], seq: int) -> tuple[Path, Path, Path]:
    base = Path(state_dir) / "baselines" / f"{seq:06d}"
    return (base.with_suffix(".records.jsonl"), base.with_suffix(".header.json"), base.with_suffix(".header.json.sig"))


def _write_new(path: Path, data: bytes) -> None:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            n = os.write(fd, view[offset:])
            if n <= 0:
                raise OSError("short write while creating baseline file")
            offset += n
        os.fsync(fd)
    finally:
        os.close(fd)


def create_baseline(
    state_dir: str | os.PathLike[str],
    records: list[dict[str, Any]],
    options: dict[str, Any],
    *,
    root_b64: str,
    host_id: str,
    private_key: Ed25519PrivateKey,
    prev_header: dict[str, Any] | None = None,
    claimed_time_ns: int | None = None,
) -> tuple[dict[str, Any], str]:
    """Persist and sign the next baseline version; never intentionally overwrite."""
    options = dict(options)
    options.setdefault("anchors", [])
    options.setdefault("risk", {"upload_dirs": [], "config_globs": []})
    _validate_options(options)
    key_fp = fingerprint(private_key.public_key())
    if prev_header is None:
        seq = 1
        previous_hash = ZERO_HASH
    else:
        prior_seq = prev_header.get("baseline_seq")
        if not isinstance(prior_seq, int) or isinstance(prior_seq, bool) or prior_seq < 1:
            raise BaselineError("previous baseline sequence is invalid")
        if prev_header.get("host_id") != host_id or prev_header.get("root_b64") != root_b64:
            raise BaselineError("previous baseline host/root mismatch")
        if prev_header.get("key_fp") != key_fp:
            raise BaselineError("previous baseline signing key mismatch")
        seq = prior_seq + 1
        previous_hash = hashlib.sha256(canonical_json(prev_header)).hexdigest()
    records_blob = _records_bytes(records)
    if len(records_blob) > MAX_BASELINE_RECORDS_BYTES:
        raise BaselineError("baseline records exceed size limit")
    files_digest = hashlib.sha256(records_blob).hexdigest()
    header = {
        "v": 1,
        "alg": "sha256",
        "baseline_seq": seq,
        "prev_baseline_hash": previous_hash,
        "host_id": host_id,
        "root_b64": root_b64,
        "key_fp": key_fp,
        "claimed_time_ns": time.time_ns() if claimed_time_ns is None else claimed_time_ns,
        "count": len(records),
        "files_digest": files_digest,
        "options": options,
    }
    header_hash = hashlib.sha256(canonical_json(header)).hexdigest()
    signature = {"sig_b64": sign(private_key, "baseline", header_hash)}
    records_path, header_path, signature_path = _seq_paths(state_dir, seq)
    records_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        _write_new(records_path, records_blob)
        _write_new(header_path, canonical_json(header) + b"\n")
        _write_new(signature_path, canonical_json(signature) + b"\n")
        if os.name == "posix":
            dir_fd = os.open(records_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except FileExistsError as exc:
        raise BaselineError(f"baseline version already exists or is incomplete: {seq}") from exc
    return header, header_hash


def load_baseline(
    state_dir: str | os.PathLike[str], seq: int, public_key: Ed25519PublicKey
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    """Load a baseline after checking signature, file digest, and prior links."""
    if seq < 1:
        raise ValueError("baseline sequence must be positive")
    records_path, header_path, signature_path = _seq_paths(state_dir, seq)
    try:
        header_data = read_bounded_file(header_path, MAX_BASELINE_HEADER_BYTES)
        signature_data = read_bounded_file(signature_path, 64 * 1024)
        header = parse_json(header_data)
        signature_obj = parse_json(signature_data)
        records_data = read_bounded_file(records_path, MAX_BASELINE_RECORDS_BYTES)
    except (OSError, ValueError) as exc:
        raise BaselineError(f"baseline {seq} is missing or malformed: {exc}") from exc
    if not isinstance(signature_obj, dict):
        raise BaselineError("baseline signature must be a JSON object")
    if header_data != canonical_json(header) + b"\n":
        raise BaselineError("baseline header is not canonical JSON")
    if signature_data != canonical_json(signature_obj) + b"\n":
        raise BaselineError("baseline signature file is not canonical JSON")
    _validate_header(header, seq)
    header_hash = hashlib.sha256(canonical_json(header)).hexdigest()
    if header.get("key_fp") != fingerprint(public_key):
        raise BaselineError("baseline signing key fingerprint mismatch")
    if not verify(public_key, "baseline", header_hash, signature_obj.get("sig_b64", "")):
        raise BaselineError("baseline signature verification failed")
    if hashlib.sha256(records_data).hexdigest() != header.get("files_digest"):
        raise BaselineError("baseline records digest mismatch")
    try:
        lines = records_data.splitlines()
        if records_data and not records_data.endswith(b"\n"):
            raise ValueError("records file has an incomplete final line")
        if any(not line for line in lines):
            raise ValueError("records file contains an empty line")
        records = [parse_json(line) for line in lines]
        if any(not isinstance(record, dict) for record in records):
            raise ValueError("record must be a JSON object")
        if any(canonical_json(record) != line for record, line in zip(records, lines, strict=True)):
            raise ValueError("record line is not canonical JSON")
        if len(records) != header.get("count"):
            raise ValueError("record count mismatch")
        paths = [b64_to_path(record["path_b64"]) for record in records]
        if paths != sorted(paths) or len(set(paths)) != len(paths):
            raise ValueError("record paths are unordered or duplicated")
    except (ValueError, KeyError, TypeError) as exc:
        raise BaselineError(f"baseline records are invalid: {exc}") from exc
    if seq == 1:
        if header.get("prev_baseline_hash") != ZERO_HASH:
            raise BaselineError("baseline chain does not begin at zero")
    else:
        previous, _, previous_hash = load_baseline(state_dir, seq - 1, public_key)
        if previous.get("host_id") != header.get("host_id") or previous.get("root_b64") != header.get("root_b64"):
            raise BaselineError("baseline chain host/root mismatch")
        if previous_hash != header.get("prev_baseline_hash"):
            raise BaselineError("baseline chain link mismatch")
    return header, records, header_hash

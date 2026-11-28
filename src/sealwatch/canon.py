"""Canonical JSON and byte-preserving path helpers used by signed data."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import unicodedata
from typing import Any

DEFAULT_JSON_LIMIT = 1024 * 1024
MAX_JSON_DEPTH = 32


def _check_json_value(value: Any, where: str = "$") -> None:
    """Reject non-JSON types, non-string object keys, and floats recursively."""
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise TypeError(f"floats are not allowed in canonical JSON at {where}")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_json_value(item, f"{where}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"JSON object keys must be strings at {where}")
            _check_json_value(item, f"{where}.{key}")
        return
    raise TypeError(f"unsupported JSON value {type(value).__name__} at {where}")


def canonical_json(value: Any) -> bytes:
    """Serialize JSON using the project's exact deterministic encoding."""
    _check_json_value(value)
    text = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return text.encode("ascii")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_float(value: str) -> None:
    raise ValueError(f"floats are not allowed in JSON: {value}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant is not allowed: {value}")


def _check_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting exceeds maximum depth {MAX_JSON_DEPTH}")
    if isinstance(value, dict):
        for item in value.values():
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)


def parse_json(data: bytes | str, *, max_len: int = DEFAULT_JSON_LIMIT) -> Any:
    """Parse bounded JSON while rejecting duplicates, floats, and excess depth."""
    if max_len < 0:
        raise ValueError("max_len must be non-negative")
    raw_length = len(data) if isinstance(data, bytes) else len(data.encode("utf-8", "surrogatepass"))
    if raw_length > max_len:
        raise ValueError(f"JSON input exceeds maximum length {max_len}")
    try:
        value = json.loads(
            data,
            object_pairs_hook=_unique_object,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _check_json_value(value)
    _check_depth(value)
    return value


def read_bounded_file(path: str | os.PathLike[str], max_bytes: int) -> bytes:
    """Read one regular file through a no-follow descriptor with a strict byte cap."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("expected a regular file")
        data = bytearray()
        while len(data) <= max_bytes:
            block = os.read(fd, min(64 * 1024, max_bytes + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > max_bytes:
            raise ValueError(f"file exceeds size limit ({max_bytes} bytes)")
        return bytes(data)
    finally:
        os.close(fd)


def canonical_bytes(value: Any) -> bytes:
    """Contract name for the canonical JSON byte representation."""
    return canonical_json(value)


def loads_strict(data: bytes | str, max_len: int = DEFAULT_JSON_LIMIT) -> Any:
    """Contract name for strict bounded JSON parsing."""
    return parse_json(data, max_len=max_len)


def path_to_b64(path: bytes | str | os.PathLike[str] | os.PathLike[bytes]) -> str:
    """Encode the raw filesystem bytes for a path, without lossy text decoding."""
    return base64.b64encode(os.fsencode(path)).decode("ascii")


def b64_to_path(encoded: str) -> bytes:
    """Decode a canonical base64 path representation to raw filesystem bytes."""
    if not isinstance(encoded, str):
        raise TypeError("encoded path must be a string")
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("invalid base64 path") from exc
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise ValueError("non-canonical base64 path")
    return raw


b64_path = path_to_b64
unb64_path = b64_to_path


def sha256_hex(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def display_path(raw_path: bytes) -> str:
    """Render raw path bytes readably while escaping control and invalid bytes."""
    if not isinstance(raw_path, bytes):
        raise TypeError("raw_path must be bytes")
    text = os.fsdecode(raw_path)
    displayed: list[str] = []
    for character in text:
        if 0xDC80 <= ord(character) <= 0xDCFF:
            displayed.append(f"\\x{ord(character) - 0xDC00:02x}")
        elif (
            character.isprintable()
            and character not in {"\\"}
            and unicodedata.bidirectional(character)
            not in {"RLO", "LRO", "RLE", "LRE", "PDF", "RLI", "LRI", "FSI", "PDI"}
        ):
            displayed.append(character)
        elif character == "\\":
            displayed.append("\\\\")
        else:
            codepoint = ord(character)
            if codepoint <= 0xFF:
                displayed.append(f"\\x{codepoint:02x}")
            else:
                displayed.append(f"\\u{codepoint:04x}")
    return "".join(displayed)


def display_text(text: str) -> str:
    """Escape terminal-active characters in arbitrary diagnostic text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return display_path(os.fsencode(text))

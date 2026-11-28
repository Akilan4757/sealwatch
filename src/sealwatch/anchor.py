"""Append-only anchor record formatting, file delivery, and consistency checks."""

from __future__ import annotations

import os
import re
import smtplib
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from sealwatch.canon import canonical_json, parse_json, read_bounded_file

MAX_ANCHOR_FILE_BYTES = 256 * 1024 * 1024
MAX_PENDING_BYTES = 64 * 1024 * 1024

_RECORD = re.compile(
    r"^sealwatch-anchor v1 host=([0-9a-f]{32}) key=([0-9a-f]{64}) "
    r"seq=([1-9][0-9]*) hash=([0-9a-f]{64})$"
)


class AnchorError(ValueError):
    """An anchor could not be encoded, stored, or matched to the log."""


@dataclass(frozen=True)
class Anchor:
    seq: int
    entry_hash: str
    host: str
    key_fp: str

    def line(self) -> str:
        return (
            f"sealwatch-anchor v1 host={self.host} key={self.key_fp} "
            f"seq={self.seq} hash={self.entry_hash}"
        )


class FileChannel:
    """A file-backed anchor sink; use only a remote or append-only destination."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def send(self, record: str) -> None:
        if "\n" in record or "\r" in record:
            raise AnchorError("anchor record must be one line")
        raw = record.encode("ascii") + b"\n"
        flags = (
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.path, flags, 0o600)
        try:
            written = os.write(fd, raw)
            if written != len(raw):
                raise OSError("short write while appending anchor")
            os.fsync(fd)
        finally:
            os.close(fd)


class EmailChannel:
    """SMTP anchor delivery using verified STARTTLS or implicit TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        sender: str,
        recipient: str,
        *,
        username: str | None = None,
        password: str | None = None,
        implicit_tls: bool = False,
        timeout: float = 15.0,
    ):
        if not host or not sender or not recipient:
            raise ValueError("SMTP host, sender and recipient are required")
        if not 1 <= port <= 65535:
            raise ValueError("SMTP port must be between 1 and 65535")
        if (username is None) != (password is None):
            raise ValueError("SMTP username and password must be supplied together")
        self.host = host
        self.port = port
        self.sender = sender
        self.recipient = recipient
        self.username = username
        self.password = password
        self.implicit_tls = implicit_tls
        self.timeout = timeout

    def send(self, record: str) -> None:
        if "\r" in record or "\n" in record:
            raise AnchorError("anchor record must be one line")
        anchor_match = _RECORD.fullmatch(record)
        if not anchor_match:
            raise AnchorError("invalid anchor record format")
        host_id, _key_fp, seq, _digest = anchor_match.groups()
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = self.recipient
        message["Subject"] = f"[sealwatch] anchor {host_id[:8]} seq={seq}"
        message.set_content(record + "\n")
        context = ssl.create_default_context()
        if self.implicit_tls:
            with smtplib.SMTP_SSL(
                self.host, self.port, timeout=self.timeout, context=context
            ) as client:
                self._deliver(client, message)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as client:
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
                self._deliver(client, message)

    def _deliver(self, client: Any, message: EmailMessage) -> None:
        if self.username is not None:
            client.login(self.username, self.password)
        client.send_message(message)


def make_anchor(sealed_entry: dict[str, Any]) -> Anchor:
    try:
        entry = sealed_entry["entry"]
        return Anchor(
            seq=entry["seq"],
            entry_hash=sealed_entry["entry_hash"],
            host=entry["host_id"],
            key_fp=entry["key_fp"],
        )
    except (KeyError, TypeError) as exc:
        raise AnchorError("sealed log record has malformed anchor fields") from exc


def parse_anchor_file(path: str | os.PathLike[str]) -> list[Anchor]:
    anchors: list[Anchor] = []
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if os.fstat(fd).st_size > MAX_ANCHOR_FILE_BYTES:
            raise AnchorError("anchor file exceeds size limit")
        stream = os.fdopen(fd, "rb", closefd=False)
        while True:
            line = stream.readline(2049)
            if not line:
                break
            if len(line) > 2048:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(2049)
                continue
            try:
                text = line.rstrip(b"\r\n").decode("ascii")
            except UnicodeDecodeError:
                continue
            match = _RECORD.fullmatch(text)
            if match:
                host, fp, seq, digest = match.groups()
                anchors.append(Anchor(int(seq), digest, host, fp))
    finally:
        os.close(fd)
    return anchors


def check_anchors(log_entries: Iterable[dict[str, Any]], anchors: Iterable[Anchor]) -> list[str]:
    entries = {record.get("entry", {}).get("seq"): record for record in log_entries}
    anchors_by_seq: dict[int, set[tuple[str, str, str]]] = {}
    issues: list[str] = []
    for anchor in anchors:
        anchors_by_seq.setdefault(anchor.seq, set()).add(
            (anchor.entry_hash, anchor.host, anchor.key_fp)
        )
    for seq, values in sorted(anchors_by_seq.items()):
        if len(values) > 1:
            issues.append(f"V014: conflicting anchors for sequence {seq}")
        record = entries.get(seq)
        if record is None:
            issues.append(f"V013: log head is behind anchored sequence {seq}")
            continue
        entry = record.get("entry", {})
        expected = (record.get("entry_hash"), entry.get("host_id"), entry.get("key_fp"))
        if expected not in values:
            issues.append(f"V012: anchor differs from log entry at sequence {seq}")
    return issues


def queue_pending(state_dir: str | os.PathLike[str], anchor: Anchor) -> None:
    path = Path(state_dir) / "anchors" / "pending.jsonl"
    raw = canonical_json(
        {"seq": anchor.seq, "entry_hash": anchor.entry_hash, "host": anchor.host, "key_fp": anchor.key_fp}
    ) + b"\n"
    if path.exists() and path.lstat().st_size + len(raw) > MAX_PENDING_BYTES:
        raise AnchorError("pending anchor queue exceeds size limit")
    flags = (
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        if os.write(fd, raw) != len(raw):
            raise OSError("short write while queuing anchor")
        os.fsync(fd)
    finally:
        os.close(fd)


def deliver_pending(
    state_dir: str | os.PathLike[str], channels: Iterable[FileChannel]
) -> int:
    """Try all pending anchors, preserving failures and returning failed count."""
    root = Path(state_dir) / "anchors"
    pending_path = root / "pending.jsonl"
    sent_path = root / "sent.jsonl"
    channel_list = list(channels)
    if not pending_path.exists():
        return 0
    remaining: list[bytes] = []
    failures = 0
    for line in read_bounded_file(pending_path, MAX_PENDING_BYTES).splitlines(keepends=True):
        try:
            obj = parse_json(line.rstrip(b"\r\n"))
            anchor = Anchor(obj["seq"], obj["entry_hash"], obj["host"], obj["key_fp"])
        except (ValueError, KeyError, TypeError):
            failures += 1
            remaining.append(line)
            continue
        delivered = 0
        for channel in channel_list:
            try:
                channel.send(anchor.line())
                delivered += 1
            except OSError:
                continue
        if delivered == len(channel_list) and delivered > 0:
            fd = os.open(sent_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            try:
                os.write(fd, canonical_json(obj) + b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
        else:
            failures += 1
            remaining.append(line)
    from sealwatch.store import atomic_write

    atomic_write(pending_path, b"".join(remaining))
    return failures

"""Local state-directory management and durable file operations (Linux target)."""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from sealwatch.errors import StoreError as BaseStoreError


class StoreError(BaseStoreError):
    """State storage is unsafe or an operation could not be completed."""


@dataclass(frozen=True)
class StatePaths:
    root: Path
    keys: Path
    baselines: Path
    log: Path
    findings: Path
    anchors: Path
    reports: Path
    lock: Path


def default_state_root(name: str) -> Path:
    """Return the plan's root/non-root default location for a monitor name."""
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise ValueError("state name must be one non-empty path component")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/sealwatch") / name
    return Path.home() / ".local" / "state" / "sealwatch" / name


def _ensure_private_dir(path: Path) -> None:
    try:
        existed = path.exists() or path.is_symlink()
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
    except OSError as exc:
        raise StoreError(f"cannot create or inspect state directory {path}: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise StoreError("state directory must be a real directory, not a symlink")
    if existed and os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
        raise StoreError(f"existing state directory permissions are too loose: {path}")


def check_permissions(state_dir: str | os.PathLike[str], key_file: str | os.PathLike[str] | None = None) -> None:
    """Refuse a state directory or private key accessible to group/other users."""
    if os.name != "posix":
        raise StoreError("SealWatch state operations require Linux/POSIX permissions")
    state_path = Path(state_dir)
    state_info = state_path.lstat()
    if not stat.S_ISDIR(state_info.st_mode):
        raise StoreError("state path is not a real directory")
    if stat.S_IMODE(state_info.st_mode) & 0o077:
        raise StoreError("state directory permissions are too loose; require mode 0700")
    if key_file is not None:
        key_path = Path(key_file)
        key_info = key_path.lstat()
        if not stat.S_ISREG(key_info.st_mode):
            raise StoreError("private key path is not a regular file")
        if stat.S_IMODE(key_info.st_mode) & 0o077:
            raise StoreError("private key permissions are too loose; require mode 0600")


def initialize(state_dir: str | os.PathLike[str]) -> StatePaths:
    """Create the state tree and a fresh random 16-byte host identifier."""
    root = Path(state_dir)
    try:
        _ensure_private_dir(root)
        subdirs = {name: root / name for name in ("keys", "baselines", "log", "findings", "anchors", "reports")}
        for directory in subdirs.values():
            _ensure_private_dir(directory)
        host_id = root / "host_id"
        fd = os.open(host_id, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, secrets.token_bytes(16).hex().encode("ascii") + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        lock = root / "lock"
        lock_fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(lock_fd)
    except FileExistsError as exc:
        raise StoreError(f"state already initialized or contains unexpected files: {exc.filename}") from exc
    except OSError as exc:
        raise StoreError(f"cannot initialize state directory: {exc}") from exc
    check_permissions(root)
    return StatePaths(root=root, keys=subdirs["keys"], baselines=subdirs["baselines"],
                      log=subdirs["log"], findings=subdirs["findings"], anchors=subdirs["anchors"],
                      reports=subdirs["reports"], lock=lock)


def atomic_write(path: str | os.PathLike[str], data: bytes, *, mode: int = 0o600) -> None:
    """Durably replace a file via a same-directory temporary file."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    target = Path(path)
    if not target.parent.is_dir():
        raise StoreError("target parent directory must exist")
    temp = target.parent / f".{target.name}.{secrets.token_hex(12)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, mode)
    try:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = os.write(fd, view[offset:])
            if written <= 0:
                raise StoreError("short write while creating temporary file")
            offset += written
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp, target)
        if os.name == "posix":
            dir_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    finally:
        if fd >= 0:
            os.close(fd)


def append_line(path: str | os.PathLike[str], line: bytes) -> None:
    """Append one complete byte line and fsync it; partial writes are errors."""
    if not isinstance(line, bytes):
        raise TypeError("line must be bytes")
    if not line.endswith(b"\n"):
        raise ValueError("appended record must end with newline")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        written = os.write(fd, line)
        if written != len(line):
            raise StoreError(f"short append: wrote {written} of {len(line)} bytes")
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def locked(state_dir: str | os.PathLike[str]) -> Iterator[None]:
    """Acquire an exclusive non-blocking Linux flock for this state directory."""
    if os.name != "posix":
        raise StoreError("concurrency lock requires Linux/POSIX flock")
    import fcntl

    lock_path = Path(state_dir) / "lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise StoreError("another SealWatch operation is already running") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

"""Filesystem record construction; traversal and race-safe hashing follow in Phase 1."""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass
from typing import Any

from sealwatch.canon import b64_to_path, path_to_b64

_HASH_CHUNK_SIZE = 1024 * 1024
_DEFAULT_MAX_RECORDS = 5_000_000


@dataclass(frozen=True)
class ScanResult:
    records: list[dict[str, Any]]
    unverified: list[dict[str, Any]]
    unstable: list[str]
    ignored_count: int
    root_dev: int


class ScanLimitError(RuntimeError):
    """The scanner reached its configured resource limit."""


def _other_kind(mode: int) -> str:
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "chr"
    if stat.S_ISBLK(mode):
        return "blk"
    raise ValueError("stat mode is not a supported special-file type")


def _xattrs(name: str | bytes, mode: int, info: os.stat_result, dir_fd: int | None) -> dict[str, str]:
    if not hasattr(os, "listxattr") or not hasattr(os, "getxattr"):
        return {}
    path: str | bytes = name
    if dir_fd is not None and not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
        if isinstance(name, bytes):
            path = os.fsencode(f"/proc/self/fd/{dir_fd}/") + name
        else:
            path = f"/proc/self/fd/{dir_fd}/{name}"
    fd: int | None = None
    try:
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            if stat.S_ISDIR(mode):
                flags |= os.O_DIRECTORY
            fd = os.open(name, flags, dir_fd=dir_fd)
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("path changed before xattr read")
            path = fd
        names = os.listxattr(path, follow_symlinks=False) if not isinstance(path, int) else os.listxattr(path)
        result: dict[str, str] = {}
        for xattr_name in names:
            value = (
                os.getxattr(path, xattr_name, follow_symlinks=False)
                if not isinstance(path, int)
                else os.getxattr(path, xattr_name)
            )
            result[os.fsdecode(xattr_name)] = hashlib.sha256(value).hexdigest()
        return result
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.ENOSYS}:
            return {}
        raise
    finally:
        if fd is not None:
            os.close(fd)


def build_record(
    name: str | bytes,
    relative_path: str | bytes,
    info: os.stat_result,
    *,
    dir_fd: int | None = None,
) -> dict[str, Any]:
    """Build the metadata portion of one file record from an lstat result.

    Regular-file content hashing and xattr reads are separate scan steps. This
    helper never opens a file; symlinks are read with readlink and not followed.
    """
    mode = info.st_mode
    if stat.S_ISREG(mode):
        kind, other = "file", None
    elif stat.S_ISDIR(mode):
        kind, other = "dir", None
    elif stat.S_ISLNK(mode):
        kind, other = "symlink", None
    else:
        kind, other = "other", _other_kind(mode)

    target_b64 = None
    if kind == "symlink":
        target = os.readlink(name, dir_fd=dir_fd) if dir_fd is not None else os.readlink(name)
        after_link = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino, info.st_ctime_ns) != (
            after_link.st_dev,
            after_link.st_ino,
            after_link.st_ctime_ns,
        ):
            raise OSError("symlink changed while reading its target")
        target_b64 = path_to_b64(target)

    return {
        "ctime_ns": info.st_ctime_ns,
        "dev": info.st_dev,
        "gid": info.st_gid,
        "ino": info.st_ino,
        "link_target_b64": target_b64,
        "mode": mode,
        "mtime_ns": info.st_mtime_ns,
        "nlink": info.st_nlink,
        "other_kind": other,
        "path_b64": path_to_b64(relative_path),
        "sha256": None,
        "size": info.st_size,
        "type": kind,
        "uid": info.st_uid,
        "xattrs": _xattrs(name, mode, info, dir_fd),
    }


def lstat_record(path: str | bytes, relative_path: str | bytes | None = None) -> dict[str, Any]:
    """Convenience wrapper for a non-following lstat plus metadata record."""
    info = os.lstat(path)
    return build_record(path, path if relative_path is None else relative_path, info)


def _stable_identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
    )


def hash_regular_file(
    name: str | bytes,
    *,
    dir_fd: int | None = None,
    retries: int = 1,
    chunk_size: int = _HASH_CHUNK_SIZE,
) -> tuple[str | None, bool]:
    """Hash a regular file without following links and detect concurrent writes.

    Returns ``(sha256_hex, False)`` when stable, or ``(None, True)`` after the
    retry budget is exhausted because the file changed during observation.
    """
    if os.name != "posix":
        raise OSError("race-safe file hashing requires Linux/POSIX open flags")
    if retries < 0 or chunk_size <= 0:
        raise ValueError("retries must be non-negative and chunk_size positive")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    for attempt in range(retries + 1):
        before = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise OSError("path is not a regular file")
        fd = os.open(name, flags, dir_fd=dir_fd)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
                before.st_dev,
                before.st_ino,
            ):
                raise OSError("file changed between lstat and open")
            digest = hashlib.sha256()
            while True:
                block = os.read(fd, chunk_size)
                if not block:
                    break
                digest.update(block)
            after = os.fstat(fd)
        finally:
            os.close(fd)
        if (
            _stable_identity(before)
            == _stable_identity(opened)
            == _stable_identity(after)
        ):
            return digest.hexdigest(), False
        if attempt == retries:
            return None, True
    raise AssertionError("unreachable retry state")


def _ignored(relative_path: bytes, rules: list[dict[str, str]]) -> bool:
    displayed = os.fsdecode(relative_path)
    for rule in rules:
        kind, value = rule.get("kind"), rule.get("value")
        if not isinstance(value, str):
            raise TypeError("ignore rule value must be a string")
        if kind == "prefix":
            prefix = value.rstrip("/")
            if displayed == prefix or displayed.startswith(prefix + "/"):
                return True
        elif kind == "glob":
            if fnmatch.fnmatchcase(displayed, value):
                return True
        else:
            raise ValueError(f"unsupported ignore rule kind: {kind!r}")
    return False


def scan(
    root: str | bytes | os.PathLike[str] | os.PathLike[bytes],
    *,
    ignore: list[dict[str, str]] | None = None,
    one_file_system: bool = False,
    max_records: int = _DEFAULT_MAX_RECORDS,
) -> ScanResult:
    """Walk a root without following symlinks, hashing stable regular files.

    The root is opened first with ``O_NOFOLLOW`` and ``fwalk`` is anchored at
    that descriptor. Unreadable/unstable children are returned explicitly.
    """
    if os.name != "posix":
        raise OSError("SealWatch scanning requires Linux/POSIX filesystem APIs")
    if max_records <= 0:
        raise ValueError("max_records must be positive")
    rules = ignore or []
    root_path = os.fspath(root)
    root_info = os.lstat(root_path)
    if stat.S_ISLNK(root_info.st_mode):
        raise OSError("scan root must not be a symlink")
    if not stat.S_ISDIR(root_info.st_mode):
        raise NotADirectoryError(root_path)
    root_fd = os.open(
        root_path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
    )
    records: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    unstable: list[str] = []
    ignored_count = 0
    walk_errors: list[dict[str, Any]] = []
    try:
        opened_root = os.fstat(root_fd)
        if (opened_root.st_dev, opened_root.st_ino) != (root_info.st_dev, root_info.st_ino):
            raise OSError("scan root changed between lstat and open")
        root_dev = opened_root.st_dev

        def on_walk_error(exc: OSError) -> None:
            filename = os.fsencode(exc.filename or b"<unknown>")
            if os.path.isabs(filename):
                try:
                    filename = os.path.relpath(filename, os.fsencode(root_path))
                except ValueError:
                    filename = b"<unknown>"
            filename = filename.removeprefix(b"./")
            walk_errors.append(
                {"path_b64": path_to_b64(filename), "errno": exc.errno, "reason": str(exc)}
            )

        for dir_path, dir_names, file_names, dir_fd in os.fwalk(
            b".", topdown=True, onerror=on_walk_error, follow_symlinks=False, dir_fd=root_fd
        ):
            current = b"" if dir_path == b"." else dir_path.removeprefix(b"./")
            keep_dirs: list[bytes] = []
            for name in list(dir_names) + list(file_names):
                relative = name if not current else current + b"/" + name
                if _ignored(relative, rules):
                    ignored_count += 1
                    continue
                try:
                    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    record = build_record(name, relative, info, dir_fd=dir_fd)
                    if record["type"] == "file":
                        digest, is_unstable = hash_regular_file(name, dir_fd=dir_fd)
                        after_hash = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                        if _stable_identity(info) != _stable_identity(after_hash):
                            digest, is_unstable = None, True
                        record["sha256"] = digest
                        if is_unstable:
                            unstable.append(record["path_b64"])
                    records.append(record)
                    if record["type"] == "dir" and (
                        not one_file_system or info.st_dev == root_dev
                    ):
                        keep_dirs.append(name)
                except OSError as exc:
                    unverified.append(
                        {
                            "path_b64": path_to_b64(relative),
                            "errno": exc.errno,
                            "reason": str(exc),
                        }
                    )
                if len(records) + len(unverified) > max_records:
                    raise ScanLimitError(f"scan exceeded max_records={max_records}")
            dir_names[:] = keep_dirs
    finally:
        os.close(root_fd)
    records.sort(key=lambda item: b64_to_path(item["path_b64"]))
    unverified.extend(walk_errors)
    unverified.sort(key=lambda item: b64_to_path(item["path_b64"]))
    return ScanResult(records, unverified, unstable, ignored_count, root_dev)

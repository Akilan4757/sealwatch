"""Bounded TOML configuration; secrets are isolated in a mode-0600 file."""

from __future__ import annotations

import os
import stat
import tomllib
from pathlib import Path
from typing import Any

MAX_CONFIG_BYTES = 64 * 1024


def _read(path: Path, *, secret: bool = False) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"configuration path is not a regular file: {path.name}")
        if secret and os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("secrets.toml must have mode 0600")
        data = bytearray()
        while len(data) <= MAX_CONFIG_BYTES:
            block = os.read(fd, min(4096, MAX_CONFIG_BYTES + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > MAX_CONFIG_BYTES:
            raise ValueError("configuration file exceeds size limit")
    finally:
        os.close(fd)
    result = tomllib.loads(data.decode("utf-8"))
    if not isinstance(result, dict):
        raise TypeError("TOML root must be a table")
    return result


def load_config(state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(state_dir) / "config.toml"
    return _read(path) if path.exists() else {}


def load_secrets(state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(state_dir) / "secrets.toml"
    return _read(path, secret=True) if path.exists() else {}


def smtp_settings(state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    config = load_config(state_dir).get("smtp", {})
    secrets = load_secrets(state_dir).get("smtp", {})
    if not isinstance(config, dict) or not isinstance(secrets, dict):
        raise TypeError("SMTP settings must be TOML tables")
    host = config.get("host")
    port = config.get("port", 587)
    sender = config.get("from")
    username = config.get("username")
    password = secrets.get("password")
    implicit_tls = config.get("implicit_tls", False)
    if not isinstance(host, str) or not isinstance(sender, str):
        raise TypeError("config.toml [smtp] requires host and from")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("SMTP port must be an integer from 1 to 65535")
    if username is not None and not isinstance(username, str):
        raise TypeError("SMTP username must be a string")
    if password is not None and not isinstance(password, str):
        raise TypeError("SMTP password must be a string")
    if (username is None) != (password is None):
        raise ValueError("SMTP username and password must be configured together")
    if not isinstance(implicit_tls, bool):
        raise TypeError("SMTP implicit_tls must be a boolean")
    return {
        "host": host,
        "port": port,
        "sender": sender,
        "username": username,
        "password": password,
        "implicit_tls": implicit_tls,
    }

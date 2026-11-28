"""Ed25519 key management and domain-separated signatures."""

from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import os
import re
import stat

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_KINDS = frozenset({"entry", "baseline", "anchor"})
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_KEY_FILE = 16 * 1024


def _passphrase_bytes(passphrase: str | bytes | None) -> bytes | None:
    if passphrase is None:
        return None
    result = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
    if not isinstance(result, bytes):
        raise TypeError("passphrase must be str, bytes, or None")
    if not result:
        raise ValueError("passphrase must not be empty")
    return result


def _write_new(path: str | os.PathLike[str], data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    else:
        os.close(fd)


def generate_key(
    private_path: str | os.PathLike[str],
    public_path: str | os.PathLike[str],
    passphrase: str | bytes | None = None,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Create a new Ed25519 keypair as PKCS8 PEM and public PEM files.

    Files are created exclusively (existing files are never overwritten). The
    caller should create and protect the containing state directory first.
    """
    password = _passphrase_bytes(passphrase)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password is not None
        else serialization.NoEncryption()
    )
    private_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_pem = public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _write_new(private_path, private_pem, 0o600)
    try:
        _write_new(public_path, public_pem, 0o644)
    except BaseException:
        try:
            os.unlink(private_path)
        except OSError:
            pass
        raise
    return private, public


def _read_limited(path: str | os.PathLike[str], *, private: bool = False) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("key path must be a regular file")
        if private and os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("private key permissions are too loose; require mode 0600")
        chunks = bytearray()
        while len(chunks) <= _MAX_KEY_FILE:
            block = os.read(fd, min(4096, _MAX_KEY_FILE + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        if len(chunks) > _MAX_KEY_FILE:
            raise ValueError("key file exceeds size limit")
        return bytes(chunks)
    finally:
        os.close(fd)


def load_private(
    path: str | os.PathLike[str], passphrase: str | bytes | None = None
) -> Ed25519PrivateKey:
    """Load a PKCS8 Ed25519 private key, refusing group/other-accessible files."""
    password = _passphrase_bytes(passphrase)
    try:
        key = serialization.load_pem_private_key(
            _read_limited(path, private=True), password=password
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("unable to load private key (wrong passphrase or invalid PEM)") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("private key is not Ed25519")
    return key


def load_public(path: str | os.PathLike[str]) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a bounded PEM file."""
    try:
        key = serialization.load_pem_public_key(_read_limited(path))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid public key PEM") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("public key is not Ed25519")
    return key


def fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return lowercase SHA-256 hex of the raw 32-byte Ed25519 public key."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("public_key must be an Ed25519 public key")
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def grouped_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Display the fingerprint in four-hex-character groups."""
    value = fingerprint(public_key)
    return " ".join(value[index : index + 4] for index in range(0, len(value), 4))


def _message(kind: str, hash_hex: str) -> bytes:
    if kind not in _KINDS:
        raise ValueError(f"unsupported signature kind: {kind!r}")
    if not isinstance(hash_hex, str) or not _HASH_RE.fullmatch(hash_hex):
        raise ValueError("hash must be 64 lowercase hexadecimal characters")
    return f"sealwatch/v1/{kind}\0".encode("ascii") + bytes.fromhex(hash_hex)


def sign(private_key: Ed25519PrivateKey, kind: str, hash_hex: str) -> str:
    """Sign a hash using the domain label prescribed by design rule D4."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519 private key")
    signature = private_key.sign(_message(kind, hash_hex))
    return base64.b64encode(signature).decode("ascii")


def verify(public_key: Ed25519PublicKey, kind: str, hash_hex: str, sig_b64: str) -> bool:
    """Return False for invalid signatures and malformed signature encodings."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("public_key must be an Ed25519 public key")
    try:
        signature = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        public_key.verify(signature, _message(kind, hash_hex))
    except (InvalidSignature, ValueError, TypeError, UnicodeEncodeError, binascii.Error):
        return False
    return True


def prompt_passphrase(prompt: str = "Signing-key passphrase: ") -> bytes:
    """Read a passphrase without echoing it or placing it in argv/environment."""
    return _passphrase_bytes(getpass.getpass(prompt)) or b""


def read_passphrase_fd(fd: int, *, max_bytes: int = 4096) -> bytes:
    """Read one passphrase line from an already-open descriptor, with a size cap."""
    if not isinstance(fd, int) or fd < 0:
        raise ValueError("file descriptor must be a non-negative integer")
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    chunks = bytearray()
    while len(chunks) <= max_bytes:
        part = os.read(fd, min(256, max_bytes + 1 - len(chunks)))
        if not part or b"\n" in part:
            chunks.extend(part.split(b"\n", 1)[0])
            break
        chunks.extend(part)
    if len(chunks) > max_bytes:
        raise ValueError("passphrase input exceeds size limit")
    if chunks.endswith(b"\r"):
        chunks.pop()
    if not chunks:
        raise ValueError("passphrase must not be empty")
    return bytes(chunks)

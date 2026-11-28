"""Safe offline verification bundles containing only public verification data."""

from __future__ import annotations

import hashlib
import os
import stat
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from sealwatch import signing
from sealwatch.canon import canonical_json, parse_json, read_bounded_file
from sealwatch.verify import VerifyResult, verify_state

MAX_BUNDLE_FILES = 100_000
MAX_BUNDLE_BYTES = 1024 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_ALLOWED_ROOT_FILES = {"signing.pub", "anchors/sent.jsonl"}
_ALLOWED_TOP_DIRS = {"log", "baselines", "findings", "anchors"}


class BundleError(ValueError):
    """Bundle is unsafe, incomplete, or inconsistent with its manifest."""


def _included_files(state_dir: Path) -> list[Path]:
    try:
        root_mode = state_dir.lstat().st_mode
    except FileNotFoundError:
        raise BundleError("state directory does not exist") from None
    if not stat.S_ISDIR(root_mode):
        raise BundleError("state path is not a real directory")
    for relative in ("keys", "anchors"):
        directory = state_dir / relative
        try:
            mode = directory.lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(mode):
            raise BundleError(f"state {relative} path is not a real directory")
    files: list[Path] = []
    for relative in ("log", "baselines", "findings"):
        directory = state_dir / relative
        try:
            directory_mode = directory.lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(directory_mode):
            raise BundleError(f"state {relative} path is not a real directory")
        for path in directory.rglob("*"):
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise BundleError(f"state contains a symbolic link: {path.relative_to(state_dir)}")
            if stat.S_ISREG(mode):
                files.append(path)
    public = state_dir / "keys" / "signing.pub"
    try:
        public_mode = public.lstat().st_mode
    except FileNotFoundError:
        public_mode = None
    if public_mode is not None:
        if not stat.S_ISREG(public_mode):
            raise BundleError("public key is not a regular file")
        files.append(public)
    sent = state_dir / "anchors" / "sent.jsonl"
    try:
        sent_mode = sent.lstat().st_mode
    except FileNotFoundError:
        sent_mode = None
    if sent_mode is not None:
        if not stat.S_ISREG(sent_mode):
            raise BundleError("sent-anchor history is not a regular file")
        files.append(sent)
    return sorted(files, key=lambda path: path.relative_to(state_dir).as_posix())


def export_bundle(state_dir: str | os.PathLike[str], output: str | os.PathLike[str]) -> None:
    """Export log, baselines, findings and public key; private secrets are excluded."""
    root = Path(state_dir)
    files = _included_files(root)
    output_path = Path(output)
    try:
        output_path.resolve().relative_to(root.resolve())
    except ValueError:
        pass
    else:
        raise BundleError("output bundle must be outside the state directory")
    if len(files) >= MAX_BUNDLE_FILES:
        raise BundleError("state contains too many files for a verification bundle")
    manifest: dict[str, str] = {}
    payloads: dict[str, bytes] = {}
    total = 0
    for path in files:
        relative = path.relative_to(root).as_posix()
        if relative == "keys/signing.pub":
            relative = "signing.pub"
        content = read_bounded_file(path, MAX_BUNDLE_BYTES)
        total += len(content)
        if total > MAX_BUNDLE_BYTES:
            raise BundleError("state exceeds maximum verification-bundle size")
        manifest[relative] = hashlib.sha256(content).hexdigest()
        payloads[relative] = content
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, "w:gz") as archive:
        raw_manifest = canonical_json({"v": 1, "files": manifest})
        if len(raw_manifest) > MAX_MANIFEST_BYTES:
            raise BundleError("bundle manifest exceeds size limit")
        import io

        for relative, content in payloads.items():
            info = tarfile.TarInfo(relative)
            info.size = len(content)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(content))
        info = tarfile.TarInfo("MANIFEST.json")
        info.size = len(raw_manifest)
        info.mode = 0o600
        archive.addfile(info, io.BytesIO(raw_manifest))


def _allowed(name: str) -> bool:
    components = name.split("/")
    if any(component in {"", ".", ".."} for component in components):
        return False
    pure = PurePosixPath(name)
    if pure.is_absolute() or ".." in pure.parts or "\\" in name or not pure.parts:
        return False
    if name in _ALLOWED_ROOT_FILES:
        return True
    return pure.parts[0] in _ALLOWED_TOP_DIRS and len(pure.parts) > 1


def verify_bundle(
    bundle_path: str | os.PathLike[str], *, expect_fingerprint: str | None = None
) -> VerifyResult:
    """Validate safe archive members and manifest before running offline verify."""
    with tarfile.open(bundle_path, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > MAX_BUNDLE_FILES:
            raise BundleError("bundle contains too many files")
        extracted: dict[str, bytes] = {}
        total_size = 0
        for member in members:
            if not member.isfile() or (not _allowed(member.name) and member.name != "MANIFEST.json"):
                raise BundleError(f"unsafe or unsupported archive member: {member.name!r}")
            if member.name in extracted or member.size < 0:
                raise BundleError("duplicate archive member or invalid size")
            total_size += member.size
            if member.size > MAX_BUNDLE_BYTES or total_size > MAX_BUNDLE_BYTES:
                raise BundleError("bundle exceeds size limit")
            stream = archive.extractfile(member)
            if stream is None:
                raise BundleError("cannot read archive member")
            raw = stream.read(member.size + 1)
            if len(raw) != member.size:
                raise BundleError("archive member size mismatch")
            extracted[member.name] = raw
    try:
        manifest = parse_json(extracted.pop("MANIFEST.json"), max_len=MAX_MANIFEST_BYTES)
    except (KeyError, ValueError) as exc:
        raise BundleError("bundle manifest is missing or invalid") from exc
    if not isinstance(manifest, dict) or manifest.get("v") != 1 or not isinstance(manifest.get("files"), dict):
        raise BundleError("unsupported bundle manifest")
    expected = manifest["files"]
    if not all(
        isinstance(name, str) and isinstance(digest, str)
        and len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)
        for name, digest in expected.items()
    ):
        raise BundleError("bundle manifest has invalid file names or digests")
    if set(expected) != set(extracted):
        raise BundleError("bundle manifest file list mismatch")
    for name, raw in extracted.items():
        if not _allowed(name) or hashlib.sha256(raw).hexdigest() != expected.get(name):
            raise BundleError(f"bundle manifest hash mismatch: {name}")
    public_pem = extracted.get("signing.pub")
    if public_pem is None:
        raise BundleError("bundle has no public key")
    with tempfile.TemporaryDirectory(prefix="sealwatch-bundle-") as temporary:
        state = Path(temporary)
        for name, raw in extracted.items():
            relative = "keys/signing.pub" if name == "signing.pub" else name
            target = state.joinpath(*PurePosixPath(relative).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        public_path = state / "keys" / "signing.pub"
        public = signing.load_public(public_path)
        if expect_fingerprint and signing.fingerprint(public) != expect_fingerprint.lower():
            raise BundleError("public-key fingerprint does not match expected value")
        return verify_state(state, public)

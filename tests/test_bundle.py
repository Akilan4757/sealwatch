import hashlib
import io
import json
import tarfile

import pytest

from sealwatch import bundle


def _archive(path, members):
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


@pytest.mark.parametrize("name", ["../escape", "/absolute", "log\\escape", "log/../escape"])
def test_bundle_rejects_unsafe_member_names(tmp_path, name):
    path = tmp_path / "unsafe.tar.gz"
    _archive(path, [(name, b"bad")])

    with pytest.raises(bundle.BundleError):
        bundle.verify_bundle(path)


def test_bundle_requires_manifest_to_match_exact_members(tmp_path):
    path = tmp_path / "mismatch.tar.gz"
    manifest = json.dumps({"v": 1, "files": {"signing.pub": hashlib.sha256(b"key").hexdigest()}}).encode()
    _archive(path, [("MANIFEST.json", manifest), ("signing.pub", b"different")])

    with pytest.raises(bundle.BundleError, match="manifest hash mismatch"):
        bundle.verify_bundle(path)


def test_bundle_rejects_non_digest_manifest_values(tmp_path):
    path = tmp_path / "bad-manifest.tar.gz"
    _archive(path, [("MANIFEST.json", b'{"files":{"signing.pub":[]},"v":1}'), ("signing.pub", b"key")])

    with pytest.raises(bundle.BundleError, match="invalid file names or digests"):
        bundle.verify_bundle(path)


def test_export_refuses_symlinked_state_subdirectory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("must not be exported")
    state = tmp_path / "state"
    state.mkdir()
    (state / "findings").symlink_to(outside, target_is_directory=True)

    with pytest.raises(bundle.BundleError, match="not a real directory"):
        bundle.export_bundle(state, tmp_path / "export.tar.gz")


def test_export_refuses_to_overwrite_anything_inside_state(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    with pytest.raises(bundle.BundleError, match="outside the state directory"):
        bundle.export_bundle(state, state / "archive.tar.gz")

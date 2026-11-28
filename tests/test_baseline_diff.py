import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sealwatch import baseline, diff
from sealwatch.canon import path_to_b64


def _record(path: bytes, data: bytes = b"content"):
    return {
        "path_b64": path_to_b64(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "type": "file",
        "mode": 0o100644,
        "uid": 1,
        "gid": 1,
        "xattrs": {},
        "link_target_b64": None,
        "dev": 1,
        "ino": 1,
        "nlink": 1,
        "mtime_ns": 1,
        "ctime_ns": 1,
    }


def _create(state, records, private=None, previous=None, *, host="a" * 32, root="L3Jvb3Q="):
    return baseline.create_baseline(
        state,
        records,
        {"one_file_system": False, "ignore": []},
        root_b64=root,
        host_id=host,
        private_key=private or Ed25519PrivateKey.generate(),
        prev_header=previous,
        claimed_time_ns=100,
    )


def test_baseline_roundtrip(tmp_path):
    key = Ed25519PrivateKey.generate()
    record = _record(b"a.txt")
    header, header_hash = _create(tmp_path, [record], private=key)

    loaded_header, loaded_records, loaded_hash = baseline.load_baseline(
        tmp_path, 1, key.public_key()
    )

    assert loaded_header == header
    assert loaded_records == [record]
    assert loaded_hash == header_hash
    assert header["files_digest"] == hashlib.sha256(
        (tmp_path / "baselines" / "000001.records.jsonl").read_bytes()
    ).hexdigest()


def test_baseline_swap_with_other_key_is_rejected(tmp_path):
    key_a = Ed25519PrivateKey.generate()
    _create(tmp_path, [_record(b"a")], private=key_a)
    other_state = tmp_path / "other"
    key_b = Ed25519PrivateKey.generate()
    _create(other_state, [_record(b"b")], private=key_b)
    for suffix in ("records.jsonl", "header.json", "header.json.sig"):
        (tmp_path / "baselines" / f"000001.{suffix}").write_bytes(
            (other_state / "baselines" / f"000001.{suffix}").read_bytes()
        )

    with pytest.raises(baseline.BaselineError, match="fingerprint mismatch"):
        baseline.load_baseline(tmp_path, 1, key_a.public_key())


def test_baseline_chain_break_is_rejected(tmp_path):
    key = Ed25519PrivateKey.generate()
    header1, _ = _create(tmp_path, [_record(b"a")], private=key)
    altered_prev = dict(header1, claimed_time_ns=101)
    _create(tmp_path, [_record(b"b")], private=key, previous=altered_prev)

    with pytest.raises(baseline.BaselineError, match="chain link mismatch"):
        baseline.load_baseline(tmp_path, 2, key.public_key())


def test_files_digest_mismatch_is_rejected(tmp_path):
    key = Ed25519PrivateKey.generate()
    _create(tmp_path, [_record(b"a")], private=key)
    records_path = tmp_path / "baselines" / "000001.records.jsonl"
    records_path.write_bytes(records_path.read_bytes() + b" ")

    with pytest.raises(baseline.BaselineError, match="records digest mismatch"):
        baseline.load_baseline(tmp_path, 1, key.public_key())


def test_baseline_version_is_never_overwritten(tmp_path):
    key = Ed25519PrivateKey.generate()
    _create(tmp_path, [_record(b"a")], private=key)

    with pytest.raises(baseline.BaselineError, match="already exists"):
        _create(tmp_path, [_record(b"different")], private=key)


def test_diff_added_deleted_modified_meta_and_info():
    old = _record(b"change.txt", b"old")
    deleted = _record(b"gone.txt")
    meta_old = _record(b"meta.txt")
    info_old = _record(b"info.txt")
    new = _record(b"change.txt", b"new")
    meta_new = dict(meta_old, mode=0o100600)
    info_new = dict(info_old, mtime_ns=2)
    added = _record(b"added.txt")

    findings = diff.compare_records(
        [old, deleted, meta_old, info_old], [new, meta_new, info_new, added], detect_moves=False
    )

    assert {finding["kind"] for finding in findings} == {
        "added",
        "deleted",
        "modified",
        "meta",
        "info",
    }


def test_diff_type_change_is_modified():
    old = _record(b"same")
    new = dict(old, type="symlink", link_target_b64=path_to_b64(b"target"))

    findings = diff.compare_records([old], [new])

    assert [finding["kind"] for finding in findings] == ["modified"]


def test_move_detection_excludes_empty_files():
    empty_old = _record(b"old-empty", b"")
    empty_new = _record(b"new-empty", b"")
    moved_old = _record(b"old", b"payload")
    moved_new = _record(b"new", b"payload")

    findings = diff.compare_records([empty_old, moved_old], [empty_new, moved_new])

    assert [finding["kind"] for finding in findings] == ["added", "moved", "deleted"]

import errno
import hashlib
import os
import stat

import pytest

from sealwatch import scanner


def test_scanner_basic_types(tmp_path):
    regular = tmp_path / "plain.txt"
    regular.write_text("content")
    directory = tmp_path / "empty"
    directory.mkdir()
    link = tmp_path / "link"
    link.symlink_to(regular)

    file_record = scanner.lstat_record(regular, b"plain.txt")
    dir_record = scanner.lstat_record(directory, b"empty")
    link_record = scanner.lstat_record(link, b"link")

    assert file_record["type"] == "file"
    assert file_record["path_b64"] == "cGxhaW4udHh0"
    assert dir_record["type"] == "dir"
    assert link_record["type"] == "symlink"
    assert link_record["link_target_b64"] is not None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO support is POSIX-only")
def test_fifo_record_is_other_and_never_opened(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    record = scanner.lstat_record(fifo)

    assert record["type"] == "other"
    assert record["other_kind"] == "fifo"


@pytest.mark.skipif(os.name != "posix", reason="setuid mode bits are POSIX-only")
def test_record_preserves_setuid_mode(tmp_path):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\n")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | stat.S_ISUID)

    record = scanner.lstat_record(path)

    assert record["mode"] & stat.S_ISUID


@pytest.mark.skipif(not hasattr(os, "setxattr"), reason="xattr support is platform-specific")
def test_xattr_value_is_hashed_in_record(tmp_path):
    path = tmp_path / "with-xattr"
    path.write_text("data")
    try:
        os.setxattr(path, b"user.sealwatch-test", b"xattr-value")
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)}:
            pytest.skip("test filesystem does not support user xattrs")
        raise

    record = scanner.lstat_record(path)

    assert record["xattrs"]["user.sealwatch-test"] == hashlib.sha256(b"xattr-value").hexdigest()


@pytest.mark.skipif(os.name != "posix", reason="race-safe O_NOFOLLOW hashing is POSIX-only")
def test_hash_regular_file_streams_content(tmp_path):
    path = tmp_path / "large.bin"
    content = b"a" * (2 * 1024 * 1024 + 17)
    path.write_bytes(content)

    digest, unstable = scanner.hash_regular_file(path, chunk_size=64 * 1024)

    assert digest == hashlib.sha256(content).hexdigest()
    assert unstable is False


@pytest.mark.skipif(os.name != "posix", reason="O_NOFOLLOW is POSIX-only")
def test_hash_regular_file_does_not_follow_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("secret")
    link = tmp_path / "link"
    link.symlink_to(target)

    with pytest.raises(OSError):
        scanner.hash_regular_file(link)


@pytest.mark.skipif(os.name != "posix", reason="POSIX stability checks")
def test_unstable_file_is_not_returned_as_trusted_hash(tmp_path, monkeypatch):
    path = tmp_path / "changing"
    path.write_text("data")
    values = iter(
        [
            (1, 1, 1, 1, 1),
            (2, 2, 2, 2, 2),
            (3, 3, 3, 3, 3),
            (4, 4, 4, 4, 4),
            (5, 5, 5, 5, 5),
            (6, 6, 6, 6, 6),
        ]
    )
    monkeypatch.setattr(scanner, "_stable_identity", lambda _stat: next(values))

    digest, unstable = scanner.hash_regular_file(path, retries=1)

    assert digest is None
    assert unstable is True


@pytest.mark.skipif(os.name != "posix", reason="FIFO support is POSIX-only")
def test_fifo_hash_attempt_fails_without_blocking(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    with pytest.raises(OSError, match="not a regular file"):
        scanner.hash_regular_file(fifo)


@pytest.mark.skipif(os.name != "posix", reason="fwalk and O_NOFOLLOW are POSIX-only")
def test_scan_walks_files_and_empty_directories_in_raw_path_order(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "z.txt").write_text("z")
    (root / "empty").mkdir()
    sub = root / "sub"
    sub.mkdir()
    (sub / "a.txt").write_text("a")

    result = scanner.scan(root)

    paths = [scanner.b64_to_path(record["path_b64"]) for record in result.records]
    assert paths == [b"empty", b"sub", b"sub/a.txt", b"z.txt"]
    assert all(record["sha256"] for record in result.records if record["type"] == "file")
    assert result.unverified == []


@pytest.mark.skipif(os.name != "posix", reason="root symlink protection is POSIX-only")
def test_scan_refuses_symlink_root(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "root-link"
    link.symlink_to(real)

    with pytest.raises(OSError, match="must not be a symlink"):
        scanner.scan(link)


@pytest.mark.skipif(os.name != "posix", reason="fwalk is POSIX-only")
def test_scan_ignore_rules_prune_and_count_paths(tmp_path):
    root = tmp_path / "root"
    (root / "cache" / "nested").mkdir(parents=True)
    (root / "cache" / "nested" / "x").write_text("ignore")
    (root / "keep.txt").write_text("keep")

    result = scanner.scan(root, ignore=[{"kind": "prefix", "value": "cache/"}])

    assert [scanner.b64_to_path(r["path_b64"]) for r in result.records] == [b"keep.txt"]
    assert result.ignored_count == 1


@pytest.mark.skipif(os.name != "posix", reason="fwalk is POSIX-only")
def test_scan_does_not_traverse_symlinked_directory(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("secret")
    (root / "link").symlink_to(outside, target_is_directory=True)

    result = scanner.scan(root)

    assert [scanner.b64_to_path(r["path_b64"]) for r in result.records] == [b"link"]
    assert result.records[0]["type"] == "symlink"

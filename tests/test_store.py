import os
from multiprocessing import Process, Queue
from unittest.mock import patch

import pytest

from sealwatch import store


def test_atomic_write_replaces_complete_contents(tmp_path):
    path = tmp_path / "record.json"
    path.write_bytes(b"old")

    store.atomic_write(path, b'{"safe":true}\n')

    assert path.read_bytes() == b'{"safe":true}\n'
    assert not list(tmp_path.glob("*.tmp"))


def test_atomic_write_failure_keeps_old_file_and_cleans_temp(tmp_path):
    path = tmp_path / "record.json"
    path.write_bytes(b"old")

    with patch("sealwatch.store.os.replace", side_effect=OSError("simulated crash")), pytest.raises(
        OSError, match="simulated crash"
    ):
        store.atomic_write(path, b"new")

    assert path.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [path]


def test_append_line_requires_newline_and_appends(tmp_path):
    path = tmp_path / "events.jsonl"
    store.append_line(path, b'{"seq":1}\n')
    store.append_line(path, b'{"seq":2}\n')

    assert path.read_bytes() == b'{"seq":1}\n{"seq":2}\n'
    with pytest.raises(ValueError, match="newline"):
        store.append_line(path, b"partial")


@pytest.mark.skipif(os.name != "posix", reason="SealWatch state permissions are POSIX-only")
def test_initialize_layout_and_permissions(tmp_path):
    paths = store.initialize(tmp_path / "state")

    assert paths.root.is_dir()
    assert paths.keys.is_dir()
    assert paths.log.is_dir()
    assert len((paths.root / "host_id").read_text().strip()) == 32
    assert paths.root.stat().st_mode & 0o777 == 0o700
    store.check_permissions(paths.root)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission check")
def test_state_perms_refused(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    state.chmod(0o755)

    with pytest.raises(store.StoreError, match="too loose"):
        store.check_permissions(state)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission check")
def test_initialize_refuses_existing_loose_directory(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    state.chmod(0o755)

    with pytest.raises(store.StoreError, match="too loose"):
        store.initialize(state)


def _hold_lock(state_dir, queue):
    with store.locked(state_dir):
        queue.put("held")
        import time

        time.sleep(0.5)


@pytest.mark.skipif(os.name != "posix", reason="fcntl flock is Linux/POSIX-only")
def test_concurrent_scans_fail_fast(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "lock").touch(mode=0o600)
    queue = Queue()
    process = Process(target=_hold_lock, args=(state, queue))
    process.start()
    assert queue.get(timeout=3) == "held"
    try:
        with pytest.raises(store.StoreError, match="already running"), store.locked(state):
            pass
    finally:
        process.join(timeout=3)
        if process.is_alive():
            process.terminate()
            process.join()
    assert process.exitcode == 0

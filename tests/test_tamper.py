import json
import random

import pytest

from sealwatch import anchor, chain
from sealwatch.cli import main


def _state(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file").write_text("original")
    state = tmp_path / "state"
    assert main(["init", str(root), "--state-dir", str(state), "--unattended"]) == 0
    (root / "file").write_text("modified")
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 1
    (root / "file").write_text("original")
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 1
    return state


@pytest.fixture
def state(tmp_path):
    if __import__("os").name != "posix":
        pytest.skip("integration requires Linux scanner")
    return _state(tmp_path)


def test_edit_entry_fails_verification(state):
    log_path = state / "log" / "sealwatch.log"
    lines = log_path.read_text().splitlines()
    record = json.loads(lines[1])
    record["entry"]["summary"]["modified"] = 99
    lines[1] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n")

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_delete_middle_entry_fails_verification(state):
    # init + two file-change scans gives three signed entries.
    log_path = state / "log" / "sealwatch.log"
    lines = log_path.read_text().splitlines()
    log_path.write_text(lines[0] + "\n" + lines[2] + "\n")

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_incomplete_trailing_record_returns_exit_three(state):
    with (state / "log" / "sealwatch.log").open("ab") as stream:
        stream.write(b'{"partial":')

    result = chain.read_log(state / "log" / "sealwatch.log")
    assert result[1] is True
    assert main(["verify", "--state-dir", str(state)]) == 3


def test_garbage_log_is_reported_not_crashed(state):
    (state / "log" / "sealwatch.log").write_bytes(b"not-json\n")

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_seeded_garbage_log_corpus_fails_closed(state):
    generator = random.Random(20261128)
    log_path = state / "log" / "sealwatch.log"
    for length in (1, 2, 7, 31, 127, 1024):
        log_path.write_bytes(generator.randbytes(length))
        assert main(["verify", "--state-dir", str(state)]) in {2, 3}


def test_tail_truncation_without_anchor_is_explicitly_undetectable(state):
    log_path = state / "log" / "sealwatch.log"
    lines = log_path.read_text().splitlines()
    log_path.write_text(lines[0] + "\n")

    # Verification can validate the remaining prefix but cannot know that it was shortened.
    assert main(["verify", "--state-dir", str(state)]) == 0


def test_empty_log_is_rejected(state):
    (state / "log" / "sealwatch.log").write_bytes(b"")

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_missing_findings_file_is_detected(state):
    (state / "findings" / "000002.json").unlink()

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_wrong_public_key_is_rejected(state):
    private_path = state / "keys" / "signing.key"
    from sealwatch.signing import generate_key

    generate_key(private_path.parent / "other.key", private_path.parent / "other.pub")
    assert main(
        ["verify", "--state-dir", str(state), "--pubkey", str(private_path.parent / "other.pub")]
    ) == 2


def test_edit_baseline_records_is_detected(state):
    path = state / "baselines" / "000001.records.jsonl"
    path.write_bytes(path.read_bytes() + b"{}\n")

    assert main(["verify", "--state-dir", str(state)]) == 2


def test_recover_preserves_torn_tail_and_appends_signed_record(state):
    log_path = state / "log" / "sealwatch.log"
    with log_path.open("ab") as stream:
        stream.write(b'{"torn":')

    assert main(["recover", "--state-dir", str(state)]) == 0
    fragments = list((state / "log").glob("incomplete-*.fragment"))
    assert len(fragments) == 1
    assert fragments[0].read_bytes() == b'{"torn":'
    records, incomplete = chain.read_log(log_path)
    assert incomplete is False
    assert records[-1]["entry"]["event"] == "recover"
    assert main(["verify", "--state-dir", str(state)]) == 0


def test_anchor_file_detects_deleted_log_tail(state, tmp_path):
    log_path = state / "log" / "sealwatch.log"
    records, _ = chain.read_log(log_path)
    anchor_path = tmp_path / "remote-anchor.txt"
    anchor_path.write_text(anchor.make_anchor(records[-1]).line() + "\n")
    log_path.write_text(log_path.read_text().splitlines()[0] + "\n")

    assert main(["verify", "--state-dir", str(state), "--anchors", str(anchor_path)]) == 2

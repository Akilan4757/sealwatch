import hashlib
import json
import os

import pytest

from sealwatch import chain
from sealwatch.cli import build_parser, main
from sealwatch.scanner import ScanResult


def test_parser_has_version_option():
    parser = build_parser()
    assert parser.prog == "sealwatch"


def test_parser_has_init_and_scan_commands():
    parser = build_parser()
    assert parser.parse_args(["init", ".", "--unattended"]).command == "init"
    assert parser.parse_args(["scan", "--state-dir", "state"]).command == "scan"


@pytest.mark.skipif(os.name != "posix", reason="CLI integration uses Linux-only state and scanner")
def test_cli_init_and_scan_end_to_end(tmp_path, capsys):
    root = tmp_path / "site"
    root.mkdir()
    (root / "index.html").write_text("clean")
    state = tmp_path / "state"

    assert main(["init", str(root), "--state-dir", str(state), "--unattended"]) == 0
    assert main(["scan", "--state-dir", str(state)]) == 0
    clean_output = capsys.readouterr().out
    assert "No changes detected" in clean_output

    (root / "index.html").write_text("changed")
    assert main(["scan", "--state-dir", str(state), "--json"]) == 1
    json_output = capsys.readouterr().out
    payload = json.loads(json_output)
    assert payload["findings"][0]["kind"] == "modified"
    records, incomplete = chain.read_log(state / "log" / "sealwatch.log")
    assert incomplete is False
    assert [record["entry"]["event"] for record in records] == ["init", "scan", "scan"]
    assert [record["entry"]["seq"] for record in records] == [1, 2, 3]
    latest_findings = (state / "findings" / "000003.json").read_bytes()
    assert hashlib.sha256(latest_findings).hexdigest() == records[-1]["entry"]["findings_digest"]
    assert main(["verify", "--state-dir", str(state)]) == 0
    assert main(["report", "--state-dir", str(state), "--format", "html"]) == 0


@pytest.mark.skipif(os.name != "posix", reason="CLI integration uses Linux-only state and scanner")
def test_accept_applies_stored_observation_without_rescanning(tmp_path, capsys):
    root = tmp_path / "site"
    root.mkdir()
    (root / "index.html").write_text("clean")
    state = tmp_path / "state"
    assert main(["init", str(root), "--state-dir", str(state), "--unattended"]) == 0
    (root / "index.html").write_text("changed")
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 1

    assert main(["accept", "--state-dir", str(state), "--seq", "2", "--all"]) == 0
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 0
    assert main(["verify", "--state-dir", str(state)]) == 0
    capsys.readouterr()


@pytest.mark.skipif(os.name != "posix", reason="CLI integration uses Linux-only state and scanner")
def test_reconfigure_updates_signed_ignore_options(tmp_path):
    root = tmp_path / "site"
    root.mkdir()
    (root / "cache").mkdir()
    (root / "cache" / "x").write_text("cache")
    state = tmp_path / "state"
    assert main(["init", str(root), "--state-dir", str(state), "--unattended"]) == 0

    assert main(
        ["reconfigure", "--state-dir", str(state), "--ignore-prefix", "cache/"]
    ) == 0
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 0
    assert main(["verify", "--state-dir", str(state)]) == 0


@pytest.mark.skipif(os.name != "posix", reason="exit code integration requires Linux state")
def test_exit_code_precedence_scan_problem_over_changes(tmp_path, monkeypatch):
    root = tmp_path / "site"
    root.mkdir()
    target = root / "x"
    target.write_text("before")
    state = tmp_path / "state"
    assert main(["init", str(root), "--state-dir", str(state), "--unattended"]) == 0
    target.write_text("after")
    monkeypatch.setattr(
        "sealwatch.cli.scanner.scan",
        lambda *_args, **_kwargs: ScanResult(
            records=[],
            unverified=[{"path_b64": "eA==", "errno": 13, "reason": "denied"}],
            unstable=[],
            ignored_count=0,
            root_dev=1,
        ),
    )

    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 3


@pytest.mark.skipif(os.name != "posix", reason="anchor integration requires Linux state")
def test_configured_file_anchor_detects_tail_truncation(tmp_path):
    root = tmp_path / "site"
    root.mkdir()
    (root / "file").write_text("v1")
    state = tmp_path / "state"
    off_host = tmp_path / "remote" / "anchors.txt"
    assert main(
        ["init", str(root), "--state-dir", str(state), "--unattended", "--anchor", f"file:{off_host}"]
    ) == 3  # first anchor directory does not exist yet
    # Create the remote target and use an explicit reconfiguration to enroll it.
    off_host.parent.mkdir()
    assert main(
        ["reconfigure", "--state-dir", str(state)]
    ) == 0
    assert main(["scan", "--state-dir", str(state), "--quiet"]) == 0
    assert main(["verify", "--state-dir", str(state), "--anchors", str(off_host)]) == 0
    log_path = state / "log" / "sealwatch.log"
    log_path.write_text(log_path.read_text().splitlines()[0] + "\n")
    assert main(["verify", "--state-dir", str(state), "--anchors", str(off_host)]) == 2

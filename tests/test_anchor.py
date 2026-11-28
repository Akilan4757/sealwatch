import json
from unittest.mock import MagicMock, patch

import pytest

from sealwatch import anchor


def _sealed(seq=1, digest="ab" * 32):
    return {
        "entry": {"seq": seq, "host_id": "cd" * 16, "key_fp": "ef" * 32},
        "entry_hash": digest,
        "sig_b64": "signature",
    }


def test_anchor_line_roundtrip_and_strict_file_parser(tmp_path):
    value = anchor.make_anchor(_sealed())
    path = tmp_path / "anchors.txt"
    path.write_text("ignored line\n" + value.line() + "\n")

    assert anchor.parse_anchor_file(path) == [value]


def test_anchor_check_detects_wrong_hash_rollback_and_equivocation():
    entry = _sealed()
    assert anchor.check_anchors([entry], [anchor.make_anchor(entry)]) == []
    wrong = anchor.Anchor(1, "ff" * 32, "cd" * 16, "ef" * 32)
    assert anchor.check_anchors([entry], [wrong])[0].startswith("V012")
    assert anchor.check_anchors([], [wrong])[0].startswith("V013")
    conflict = anchor.Anchor(1, "12" * 32, "cd" * 16, "ef" * 32)
    errors = anchor.check_anchors([entry], [anchor.make_anchor(entry), conflict])
    assert any(issue.startswith("V014") for issue in errors)


def test_file_channel_appends_and_pending_is_delivered(tmp_path):
    state = tmp_path / "state"
    (state / "anchors").mkdir(parents=True)
    destination = tmp_path / "remote-anchor.txt"
    value = anchor.make_anchor(_sealed())
    anchor.queue_pending(state, value)

    failures = anchor.deliver_pending(state, [anchor.FileChannel(destination)])

    assert failures == 0
    assert destination.read_text() == value.line() + "\n"
    assert len((state / "anchors" / "sent.jsonl").read_text().splitlines()) == 1
    assert (state / "anchors" / "pending.jsonl").read_bytes() == b""


def test_failed_channel_remains_pending(tmp_path):
    state = tmp_path / "state"
    (state / "anchors").mkdir(parents=True)
    value = anchor.make_anchor(_sealed())
    anchor.queue_pending(state, value)

    failures = anchor.deliver_pending(state, [anchor.FileChannel(tmp_path / "missing" / "anchor.txt")])

    assert failures == 1
    pending = (state / "anchors" / "pending.jsonl").read_text()
    assert json.loads(pending)["seq"] == 1


def test_duplicate_anchor_hashes_are_not_equivocation():
    entry = _sealed()
    value = anchor.make_anchor(entry)

    assert anchor.check_anchors([entry], [value, value]) == []


def test_email_channel_requires_verified_starttls_and_sends_anchor():
    value = anchor.make_anchor(_sealed())
    client = MagicMock()
    client.__enter__.return_value = client

    with patch("sealwatch.anchor.smtplib.SMTP", return_value=client) as smtp:
        channel = anchor.EmailChannel("smtp.example", 587, "from@example", "audit@example")
        channel.send(value.line())

    smtp.assert_called_once()
    client.starttls.assert_called_once()
    assert client.starttls.call_args.kwargs["context"].check_hostname is True
    sent = client.send_message.call_args.args[0]
    assert sent["Subject"].startswith("[sealwatch] anchor")
    assert value.line() in sent.get_content()


def test_email_channel_rejects_invalid_anchor_and_tls_mode_is_explicit():
    with pytest.raises(anchor.AnchorError):
        anchor.EmailChannel("smtp.example", 587, "a@b", "c@d").send("bad")
    client = MagicMock()
    client.__enter__.return_value = client
    value = anchor.make_anchor(_sealed())
    with patch("sealwatch.anchor.smtplib.SMTP_SSL", return_value=client) as smtp_ssl:
        anchor.EmailChannel("smtp.example", 465, "a@b", "c@d", implicit_tls=True).send(
            value.line()
        )
    assert smtp_ssl.call_args.kwargs["context"].check_hostname is True

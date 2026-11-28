"""Contract tests for canonical serialization and lossless path handling (R01/R25)."""

import base64
import os

import pytest

from sealwatch import canon


def test_canonical_json_is_stable_and_compact():
    first = canon.canonical_json({"z": 3, "a": [True, "x"]})
    second = canon.canonical_json({"a": [True, "x"], "z": 3})

    assert first == second
    assert first == b'{"a":[true,"x"],"z":3}'


@pytest.mark.parametrize("value", [1.25, {"nested": [0.5]}, float("nan"), float("inf")])
def test_canonical_json_rejects_floats(value):
    with pytest.raises((TypeError, ValueError)):
        canon.canonical_json(value)


def test_parser_rejects_duplicate_keys():
    with pytest.raises(ValueError, match="duplicate"):
        canon.parse_json(b'{"seq":1,"seq":2}')


def test_parser_rejects_floats():
    with pytest.raises((TypeError, ValueError)):
        canon.parse_json(b'{"size":1.5}')


def test_strict_parser_enforces_size_and_depth_limits():
    with pytest.raises(ValueError, match="maximum length"):
        canon.loads_strict(b'{"x":1}', max_len=3)
    deeply_nested = (b"[" * 33) + b"0" + (b"]" * 33)
    with pytest.raises(ValueError, match="maximum depth"):
        canon.loads_strict(deeply_nested)


def test_raw_path_bytes_round_trip_in_base64():
    raw = b"uploads/invalid-\xff-name.php"

    encoded = canon.path_to_b64(raw)

    assert encoded == base64.b64encode(raw).decode("ascii")
    assert canon.b64_to_path(encoded) == raw


@pytest.mark.skipif(os.name != "posix", reason="raw non-UTF-8 filenames are a Linux/POSIX behavior")
def test_non_utf8_filesystem_name_round_trips_through_fsencode():
    raw = b"name-\xff"
    filesystem_name = raw.decode("utf-8", errors="surrogateescape")

    assert canon.b64_to_path(canon.path_to_b64(filesystem_name)) == raw


def test_display_path_escapes_terminal_control_characters():
    displayed = canon.display_path(b"uploads/evil\x1b[2J.php")

    assert "\x1b" not in displayed
    assert "\\x1b" in displayed


def test_display_path_escapes_bidi_override():
    displayed = canon.display_path("name\u202eevil".encode())

    assert "\u202e" not in displayed
    assert "\\u202e" in displayed


def test_display_text_escapes_terminal_controls():
    displayed = canon.display_text("error\x1b[31mboom")

    assert "\x1b" not in displayed
    assert "\\x1b" in displayed

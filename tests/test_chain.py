import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sealwatch import chain, signing
from sealwatch.canon import path_to_b64


def _entry(private, *, prev=None, host="ab" * 16, root=b"/srv/www"):
    return chain.build_entry(
        "scan" if prev else "init",
        "01" * 32,
        "02" * 32,
        {"added": 0, "modified": 0},
        prev,
        host_id=host,
        root_b64=path_to_b64(root),
        key_fp=signing.fingerprint(private.public_key()),
        claimed_time_ns=123,
    )


def test_chain_build_seal_and_link():
    private = Ed25519PrivateKey.generate()
    first = chain.seal(_entry(private), private)
    second = chain.seal(_entry(private, prev=first), private)

    assert first["entry"]["seq"] == 1
    assert first["entry"]["prev_hash"] == chain.ZERO_HASH
    assert second["entry"]["seq"] == 2
    assert second["entry"]["prev_hash"] == first["entry_hash"]
    assert signing.verify(private.public_key(), "entry", first["entry_hash"], first["sig_b64"])


def test_entry_binds_host_and_root():
    private = Ed25519PrivateKey.generate()
    entry = _entry(private)
    sealed = chain.seal(entry, private)

    assert entry["host_id"] == "ab" * 16
    assert entry["root_b64"] == path_to_b64(b"/srv/www")
    assert signing.verify(private.public_key(), "entry", sealed["entry_hash"], sealed["sig_b64"])


def test_append_and_read_log_reports_incomplete_trailing_record(tmp_path):
    private = Ed25519PrivateKey.generate()
    record = chain.seal(_entry(private), private)
    log_path = tmp_path / "sealwatch.log"
    chain.append(log_path, record)
    with log_path.open("ab") as stream:
        stream.write(b'{"partial":')

    records, incomplete = chain.read_log(log_path)

    assert records == [record]
    assert incomplete is True


def test_read_log_rejects_oversized_line(tmp_path):
    path = tmp_path / "sealwatch.log"
    path.write_bytes(b"x" * (chain.MAX_LOG_LINE_BYTES + 1) + b"\n")

    with pytest.raises(chain.ChainError, match="size limit"):
        chain.read_log(path)


def test_entry_rejects_invalid_host_and_digest():
    private = Ed25519PrivateKey.generate()
    with pytest.raises(chain.ChainError, match="host_id"):
        _entry(private, host="wrong")
    with pytest.raises(chain.ChainError, match="baseline_hash"):
        chain.build_entry(
            "scan",
            "bad",
            hashlib.sha256(b"x").hexdigest(),
            {},
            None,
            host_id="ab" * 16,
            root_b64=path_to_b64(b"/"),
            key_fp=signing.fingerprint(private.public_key()),
        )

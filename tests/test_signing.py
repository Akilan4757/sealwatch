import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sealwatch import signing

TEST_HASH = "12" * 32


def test_sign_verify_roundtrip(tmp_path):
    private_path = tmp_path / "signing.key"
    public_path = tmp_path / "signing.pub"
    private, public = signing.generate_key(private_path, public_path, b"correct horse")

    signature = signing.sign(private, "entry", TEST_HASH)

    assert signing.verify(public, "entry", TEST_HASH, signature)
    assert signing.load_private(private_path, b"correct horse").public_key() == public
    assert signing.load_public(public_path) == public
    assert signing.fingerprint(public) == signing.fingerprint(signing.load_public(public_path))
    assert len(signing.fingerprint(public)) == 64


def test_signature_domain_separation():
    private = Ed25519PrivateKey.generate()
    signature = signing.sign(private, "entry", TEST_HASH)

    assert signing.verify(private.public_key(), "entry", TEST_HASH, signature)
    assert not signing.verify(private.public_key(), "baseline", TEST_HASH, signature)


def test_wrong_key_rejected():
    private = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    signature = signing.sign(private, "anchor", TEST_HASH)

    assert not signing.verify(other.public_key(), "anchor", TEST_HASH, signature)


def test_encrypted_private_key_requires_correct_passphrase(tmp_path):
    private_path = tmp_path / "signing.key"
    public_path = tmp_path / "signing.pub"
    signing.generate_key(private_path, public_path, "secret")

    with pytest.raises(ValueError):
        signing.load_private(private_path, "wrong")
    with pytest.raises(ValueError):
        signing.load_private(private_path)


def test_key_files_are_created_with_restrictive_private_mode(tmp_path):
    private_path = tmp_path / "signing.key"
    public_path = tmp_path / "signing.pub"
    signing.generate_key(private_path, public_path)

    if os.name == "posix":
        assert private_path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_key_perm_refused(tmp_path):
    private_path = tmp_path / "signing.key"
    public_path = tmp_path / "signing.pub"
    signing.generate_key(private_path, public_path)
    private_path.chmod(0o644)

    with pytest.raises(PermissionError, match="permissions are too loose"):
        signing.load_private(private_path)


def test_key_generation_never_overwrites_existing_file(tmp_path):
    private_path = tmp_path / "signing.key"
    public_path = tmp_path / "signing.pub"
    private_path.write_text("keep this")

    with pytest.raises(FileExistsError):
        signing.generate_key(private_path, public_path)
    assert private_path.read_text() == "keep this"


def test_passphrase_fd_reader():
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, b"secret\n")
        os.close(write_fd)
        write_fd = -1
        assert signing.read_passphrase_fd(read_fd) == b"secret"
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def test_no_passphrase_option_is_exposed_in_cli():
    from sealwatch.cli import UsageError, build_parser

    with pytest.raises(UsageError):
        build_parser().parse_args(["--passphrase", "visible-secret"])

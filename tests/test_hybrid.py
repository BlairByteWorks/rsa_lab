"""Tests for hybrid RSA-OAEP + AES-256-GCM encryption."""

from pathlib import Path
import secrets

import pytest

from rsa_lab.hybrid import (
    HEADER_SIZE,
    hybrid_decrypt,
    hybrid_decrypt_file,
    hybrid_encrypt,
    hybrid_encrypt_file,
)
from rsa_lab.keys import generate_keypair


@pytest.fixture(scope="module")
def keypair_1024():
    return generate_keypair(bits=1024)


@pytest.mark.parametrize(
    "payload",
    [b"", b"short message", secrets.token_bytes(50 * 1024)],
    ids=["empty", "short", "50kb-binary"],
)
def test_hybrid_round_trip(keypair_1024, payload: bytes) -> None:
    env = hybrid_encrypt(payload, keypair_1024.public_key)
    assert hybrid_decrypt(env, keypair_1024) == payload


def test_hybrid_associated_data(keypair_1024) -> None:
    payload = b"authenticated envelope test"
    env = hybrid_encrypt(payload, keypair_1024.public_key, associated_data=b"user:blair")
    assert hybrid_decrypt(env, keypair_1024, associated_data=b"user:blair") == payload
    with pytest.raises(ValueError):
        hybrid_decrypt(env, keypair_1024, associated_data=b"user:mallory")


def test_hybrid_tampering_rejected(keypair_1024) -> None:
    payload = b"integrity protected data"
    env = hybrid_encrypt(payload, keypair_1024.public_key)
    enc_key_len = int.from_bytes(env[8:10], "big")

    # Tamper magic header
    tampered_magic = bytearray(env)
    tampered_magic[0] ^= 0xFF
    with pytest.raises(ValueError):
        hybrid_decrypt(bytes(tampered_magic), keypair_1024)

    # Tamper wrapped session key
    tampered_key = bytearray(env)
    tampered_key[HEADER_SIZE + 5] ^= 0x01
    with pytest.raises(ValueError):
        hybrid_decrypt(bytes(tampered_key), keypair_1024)

    # Tamper nonce
    tampered_nonce = bytearray(env)
    tampered_nonce[HEADER_SIZE + enc_key_len + 1] ^= 0x01
    with pytest.raises(ValueError):
        hybrid_decrypt(bytes(tampered_nonce), keypair_1024)

    # Tamper ciphertext / GCM tag
    tampered_ct = bytearray(env)
    tampered_ct[-1] ^= 0x01
    with pytest.raises(ValueError):
        hybrid_decrypt(bytes(tampered_ct), keypair_1024)


def test_hybrid_file_round_trip(keypair_1024, tmp_path: Path) -> None:
    src = tmp_path / "input.bin"
    enc = tmp_path / "input.bin.enc"
    dec = tmp_path / "output.bin"
    data = secrets.token_bytes(16 * 1024)
    src.write_bytes(data)

    hybrid_encrypt_file(src, enc, keypair_1024.public_key)
    hybrid_decrypt_file(enc, dec, keypair_1024)
    assert dec.read_bytes() == data

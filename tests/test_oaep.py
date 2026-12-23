"""Tests for RFC 8017 RSAES-OAEP-SHA256."""

import pytest

from rsa_lab.keys import generate_keypair
from rsa_lab.oaep import max_oaep_message_length, oaep_decrypt, oaep_encrypt


@pytest.fixture(scope="module")
def keypair_1024():
    return generate_keypair(bits=1024)


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"Hello, RSA-OAEP!",
        "Cryptography is fun! 🔐🚀 — café".encode("utf-8"),
    ],
)
def test_oaep_round_trip(keypair_1024, message: bytes) -> None:
    ct = oaep_encrypt(message, keypair_1024.public_key)
    assert len(ct) == keypair_1024.byte_length
    assert oaep_decrypt(ct, keypair_1024, use_crt=True) == message
    assert oaep_decrypt(ct, keypair_1024, use_crt=False) == message


def test_oaep_max_length_and_oversize(keypair_1024) -> None:
    max_len = max_oaep_message_length(keypair_1024.public_key)
    assert max_len == 128 - 64 - 2 == 62

    msg = b"A" * max_len
    ct = oaep_encrypt(msg, keypair_1024.public_key)
    assert oaep_decrypt(ct, keypair_1024) == msg

    with pytest.raises(ValueError):
        oaep_encrypt(b"A" * (max_len + 1), keypair_1024.public_key)


def test_oaep_is_randomized(keypair_1024) -> None:
    msg = b"identical message"
    ct1 = oaep_encrypt(msg, keypair_1024.public_key)
    ct2 = oaep_encrypt(msg, keypair_1024.public_key)
    assert ct1 != ct2
    assert oaep_decrypt(ct1, keypair_1024) == msg
    assert oaep_decrypt(ct2, keypair_1024) == msg


def test_oaep_tampered_ciphertext_and_wrong_label(keypair_1024) -> None:
    msg = b"secret payload"
    ct = bytearray(oaep_encrypt(msg, keypair_1024.public_key, label=b"ctx-1"))

    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(bytes(ct), keypair_1024, label=b"ctx-2")

    assert oaep_decrypt(bytes(ct), keypair_1024, label=b"ctx-1") == msg

    ct[-1] ^= 0x01
    with pytest.raises(ValueError, match="Decryption error"):
        oaep_decrypt(bytes(ct), keypair_1024, label=b"ctx-1")

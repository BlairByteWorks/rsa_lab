"""Tests for RFC 8017 RSASSA-PSS-SHA256."""

import pytest

from rsa_lab.keys import generate_keypair
from rsa_lab.pss import pss_sign, pss_verify


@pytest.fixture(scope="module")
def keypairs():
    return generate_keypair(bits=1024), generate_keypair(bits=1024)


def test_pss_sign_verify_round_trip(keypairs) -> None:
    kp, _ = keypairs
    msg = b"Sign this authentic document"
    sig = pss_sign(msg, kp)
    assert len(sig) == kp.byte_length
    assert pss_verify(msg, sig, kp.public_key)

    sig_std = pss_sign(msg, kp, use_crt=False)
    assert pss_verify(msg, sig_std, kp.public_key)


def test_pss_is_randomized(keypairs) -> None:
    kp, _ = keypairs
    msg = b"repeated message"
    s1 = pss_sign(msg, kp)
    s2 = pss_sign(msg, kp)
    assert s1 != s2
    assert pss_verify(msg, s1, kp.public_key)
    assert pss_verify(msg, s2, kp.public_key)


def test_pss_rejects_tampering_and_wrong_key(keypairs) -> None:
    kp, other_kp = keypairs
    msg = b"original message"
    sig = pss_sign(msg, kp)

    assert not pss_verify(b"modified message", sig, kp.public_key)

    bad_sig = bytearray(sig)
    bad_sig[len(bad_sig) // 2] ^= 0x80
    assert not pss_verify(msg, bytes(bad_sig), kp.public_key)

    assert not pss_verify(msg, sig, other_kp.public_key)
    assert not pss_verify(msg, sig[:-1], kp.public_key)


def test_pss_zero_salt_len(keypairs) -> None:
    kp, _ = keypairs
    msg = b"deterministic salt length zero"
    sig = pss_sign(msg, kp, salt_len=0)
    assert pss_verify(msg, sig, kp.public_key, salt_len=0)
    assert not pss_verify(msg, sig, kp.public_key, salt_len=32)

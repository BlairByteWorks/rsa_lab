"""Tests for RSA key generation, CRT equivalence, and PEM serialization."""

from pathlib import Path
import secrets

import pytest

from rsa_lab.keys import (
    DEFAULT_PUBLIC_EXPONENT,
    RSAKeyPair,
    RSAPublicKey,
    generate_keypair,
)


@pytest.mark.parametrize("bits", [512, 1024, 2048])
def test_generate_keypair_properties(bits: int) -> None:
    kp = generate_keypair(bits=bits)
    assert kp.bit_length == bits
    assert kp.e == DEFAULT_PUBLIC_EXPONENT == 65537
    assert kp.p != kp.q
    assert kp.p * kp.q == kp.n
    phi = (kp.p - 1) * (kp.q - 1)
    assert (kp.e * kp.d) % phi == 1
    assert abs(kp.p - kp.q) > (1 << ((bits // 2) - 100))


def test_generate_keypair_rejects_small_by_default() -> None:
    with pytest.raises(ValueError):
        generate_keypair(bits=256)

    small_kp = generate_keypair(bits=64, allow_small=True)
    assert small_kp.bit_length == 64


def test_crt_matches_standard_decrypt() -> None:
    kp = generate_keypair(bits=1024)
    pub = kp.public_key
    for _ in range(10):
        m = secrets.randbelow(kp.n - 2) + 1
        c = pub.raw_encrypt(m)
        assert kp.raw_decrypt(c, use_crt=True) == m
        assert kp.raw_decrypt(c, use_crt=False) == m


def test_pem_and_file_round_trip(tmp_path: Path) -> None:
    kp = generate_keypair(bits=1024)
    priv_path = tmp_path / "private.pem"
    pub_path = tmp_path / "public.pem"

    kp.save(priv_path, pub_path)
    loaded_kp = RSAKeyPair.load(priv_path)
    loaded_pub = RSAPublicKey.load(pub_path)

    assert loaded_kp == kp
    assert loaded_pub == kp.public_key
    assert loaded_pub.fingerprint == kp.fingerprint
    assert RSAKeyPair.from_dict(kp.to_dict()) == kp
    assert RSAPublicKey.from_dict(kp.public_key.to_dict()) == kp.public_key


def test_invalid_pem_rejected() -> None:
    with pytest.raises(ValueError):
        RSAPublicKey.from_pem("not a valid pem")
    with pytest.raises(ValueError):
        RSAKeyPair.from_pem("-----BEGIN RSA LAB PUBLIC KEY-----\nAAAA\n-----END RSA LAB PUBLIC KEY-----")

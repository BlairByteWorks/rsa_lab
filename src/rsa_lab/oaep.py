"""RFC 8017 Section 7.1 RSAES-OAEP encryption and decryption with SHA-256."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Callable

from .keys import RSAKeyPair, RSAPublicKey

_HASH_FN = hashlib.sha256
_H_LEN = _HASH_FN().digest_size  # 32 bytes


def mgf1(
    seed: bytes,
    mask_len: int,
    hash_fn: Callable[..., "hashlib._Hash"] = _HASH_FN,
) -> bytes:
    """RFC 8017 Appendix B.2.1 Mask Generation Function MGF1."""
    if mask_len < 0:
        raise ValueError("mask_len must be non-negative.")
    h_len = hash_fn().digest_size
    if mask_len > (1 << 32) * h_len:
        raise ValueError("mask too long")

    output = bytearray()
    counter = 0
    while len(output) < mask_len:
        c_bytes = counter.to_bytes(4, "big")
        output.extend(hash_fn(seed + c_bytes).digest())
        counter += 1
    return bytes(output[:mask_len])


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def max_oaep_message_length(public_key: RSAPublicKey) -> int:
    """Return the maximum plaintext byte length allowed by OAEP-SHA256."""
    return public_key.byte_length - 2 * _H_LEN - 2


def oaep_encrypt(
    message: bytes,
    public_key: RSAPublicKey,
    label: bytes = b"",
) -> bytes:
    """Encrypt ``message`` using RSAES-OAEP with SHA-256 and MGF1-SHA256."""
    k = public_key.byte_length
    max_len = max_oaep_message_length(public_key)
    if max_len < 0:
        raise ValueError(
            f"RSA modulus ({public_key.bit_length} bits) is too small for OAEP-SHA256."
        )
    if len(message) > max_len:
        raise ValueError(
            f"Message too long for {public_key.bit_length}-bit OAEP-SHA256: "
            f"{len(message)} bytes > max {max_len} bytes."
        )

    l_hash = _HASH_FN(label).digest()
    ps = b"\x00" * (k - len(message) - 2 * _H_LEN - 2)
    db = l_hash + ps + b"\x01" + message

    seed = secrets.token_bytes(_H_LEN)
    db_mask = mgf1(seed, k - _H_LEN - 1, _HASH_FN)
    masked_db = _xor_bytes(db, db_mask)
    seed_mask = mgf1(masked_db, _H_LEN, _HASH_FN)
    masked_seed = _xor_bytes(seed, seed_mask)

    em = b"\x00" + masked_seed + masked_db
    m = int.from_bytes(em, "big")
    c = public_key.raw_encrypt(m)
    return c.to_bytes(k, "big")


def oaep_decrypt(
    ciphertext: bytes,
    keypair: RSAKeyPair,
    label: bytes = b"",
    use_crt: bool = True,
) -> bytes:
    """Decrypt ``ciphertext`` using RSAES-OAEP with SHA-256 and MGF1-SHA256.

    Raises a uniform ``ValueError("Decryption error")`` on any length, range,
    padding, or label mismatch failure to avoid leaking padding details.
    """
    k = keypair.byte_length
    if len(ciphertext) != k or k < 2 * _H_LEN + 2:
        raise ValueError("Decryption error")

    c = int.from_bytes(ciphertext, "big")
    if c >= keypair.n:
        raise ValueError("Decryption error")

    m = keypair.raw_decrypt(c, use_crt=use_crt)
    em = m.to_bytes(k, "big")

    y = em[0]
    masked_seed = em[1 : 1 + _H_LEN]
    masked_db = em[1 + _H_LEN :]

    seed_mask = mgf1(masked_db, _H_LEN, _HASH_FN)
    seed = _xor_bytes(masked_seed, seed_mask)
    db_mask = mgf1(seed, k - _H_LEN - 1, _HASH_FN)
    db = _xor_bytes(masked_db, db_mask)

    l_hash = _HASH_FN(label).digest()
    l_hash_prime = db[:_H_LEN]
    rest = db[_H_LEN:]

    hash_ok = hmac.compare_digest(l_hash, l_hash_prime)

    # Scan for the 0x01 separator after leading 0x00 padding bytes
    sep_index = -1
    bad_pad = False
    for idx, byte in enumerate(rest):
        if sep_index == -1:
            if byte == 0x01:
                sep_index = idx
            elif byte != 0x00:
                bad_pad = True

    if y != 0 or not hash_ok or bad_pad or sep_index == -1:
        raise ValueError("Decryption error")

    return rest[sep_index + 1 :]

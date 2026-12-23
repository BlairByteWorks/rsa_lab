"""RFC 8017 Sections 8.1 and 9.1 RSASSA-PSS signing and verification (SHA-256)."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from .keys import RSAKeyPair, RSAPublicKey
from .oaep import mgf1

_HASH_FN = hashlib.sha256
_H_LEN = _HASH_FN().digest_size  # 32 bytes


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pss_sign(
    message: bytes,
    keypair: RSAKeyPair,
    salt_len: int = _H_LEN,
    use_crt: bool = True,
) -> bytes:
    """Sign ``message`` using RSASSA-PSS with SHA-256 and MGF1-SHA256."""
    if salt_len < 0:
        raise ValueError("salt_len must be non-negative.")

    mod_bits = keypair.bit_length
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    k = keypair.byte_length

    if em_len < _H_LEN + salt_len + 2:
        raise ValueError("RSA key size is too small for the requested PSS salt length.")

    m_hash = _HASH_FN(message).digest()
    salt = secrets.token_bytes(salt_len) if salt_len > 0 else b""
    m_prime = (b"\x00" * 8) + m_hash + salt
    h = _HASH_FN(m_prime).digest()

    ps = b"\x00" * (em_len - salt_len - _H_LEN - 2)
    db = ps + b"\x01" + salt
    db_mask = mgf1(h, em_len - _H_LEN - 1, _HASH_FN)
    masked_db = bytearray(_xor_bytes(db, db_mask))

    # Clear the leftmost (8 * em_len - em_bits) bits
    leading_zero_bits = 8 * em_len - em_bits
    if leading_zero_bits:
        masked_db[0] &= (0xFF >> leading_zero_bits)

    em = bytes(masked_db) + h + b"\xbc"
    m = int.from_bytes(em, "big")
    s = keypair.raw_decrypt(m, use_crt=use_crt)
    return s.to_bytes(k, "big")


def pss_verify(
    message: bytes,
    signature: bytes,
    public_key: RSAPublicKey,
    salt_len: int = _H_LEN,
) -> bool:
    """Verify an RSASSA-PSS-SHA256 ``signature`` against ``message``."""
    if salt_len < 0:
        return False

    k = public_key.byte_length
    if len(signature) != k:
        return False

    s = int.from_bytes(signature, "big")
    if s >= public_key.n:
        return False

    mod_bits = public_key.bit_length
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8

    if em_len < _H_LEN + salt_len + 2:
        return False

    m = public_key.raw_encrypt(s)
    # Reject if m does not fit in em_len bytes
    if m.bit_length() > em_len * 8:
        return False
    em = m.to_bytes(em_len, "big")

    if em[-1] != 0xBC:
        return False

    db_len = em_len - _H_LEN - 1
    masked_db = em[:db_len]
    h = em[db_len : db_len + _H_LEN]

    leading_zero_bits = 8 * em_len - em_bits
    if leading_zero_bits:
        mask = (0xFF << (8 - leading_zero_bits)) & 0xFF
        if masked_db[0] & mask:
            return False

    db_mask = mgf1(h, db_len, _HASH_FN)
    db = bytearray(_xor_bytes(masked_db, db_mask))
    if leading_zero_bits:
        db[0] &= (0xFF >> leading_zero_bits)

    zero_prefix_len = em_len - _H_LEN - salt_len - 2
    if any(b != 0x00 for b in db[:zero_prefix_len]):
        return False
    if db[zero_prefix_len] != 0x01:
        return False

    salt = bytes(db[-salt_len:]) if salt_len > 0 else b""
    m_hash = _HASH_FN(message).digest()
    m_prime = (b"\x00" * 8) + m_hash + salt
    h_prime = _HASH_FN(m_prime).digest()

    return hmac.compare_digest(h, h_prime)

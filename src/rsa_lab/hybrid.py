"""Hybrid encryption combining RSA-OAEP-SHA256 key wrapping with AES-256-GCM."""

from __future__ import annotations

import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import RSAKeyPair, RSAPublicKey
from .oaep import oaep_decrypt, oaep_encrypt

MAGIC = b"RSALAB1\x00"
AES_KEY_SIZE = 32  # 256-bit AES
NONCE_SIZE = 12    # 96-bit GCM nonce
HEADER_SIZE = len(MAGIC) + 2  # magic (8B) + big-endian uint16 enc_key length


def hybrid_encrypt(
    plaintext: bytes,
    public_key: RSAPublicKey,
    associated_data: bytes = b"",
) -> bytes:
    """Encrypt arbitrarily large ``plaintext`` using RSA-OAEP + AES-256-GCM.

    Envelope format::

        MAGIC (8B) || enc_key_len (2B BE) || enc_key || nonce (12B) || ct+tag
    """
    session_key = secrets.token_bytes(AES_KEY_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    enc_key = oaep_encrypt(session_key, public_key)
    header = MAGIC + len(enc_key).to_bytes(2, "big")

    # Bind envelope header to GCM authentication tag alongside caller AAD
    aad = header + associated_data
    ct_and_tag = AESGCM(session_key).encrypt(nonce, plaintext, aad)
    return header + enc_key + nonce + ct_and_tag


def hybrid_decrypt(
    envelope: bytes,
    keypair: RSAKeyPair,
    associated_data: bytes = b"",
    use_crt: bool = True,
) -> bytes:
    """Decrypt a hybrid RSA-OAEP + AES-256-GCM ``envelope``."""
    if len(envelope) < HEADER_SIZE + NONCE_SIZE + 16:
        raise ValueError("Hybrid decryption failed: envelope too short.")

    magic = envelope[: len(MAGIC)]
    if magic != MAGIC:
        raise ValueError("Hybrid decryption failed: invalid envelope magic header.")

    enc_key_len = int.from_bytes(envelope[len(MAGIC) : HEADER_SIZE], "big")
    key_start = HEADER_SIZE
    key_end = key_start + enc_key_len
    nonce_end = key_end + NONCE_SIZE

    if enc_key_len <= 0 or len(envelope) < nonce_end + 16:
        raise ValueError("Hybrid decryption failed: truncated envelope.")

    header = envelope[:HEADER_SIZE]
    enc_key = envelope[key_start:key_end]
    nonce = envelope[key_end:nonce_end]
    ct_and_tag = envelope[nonce_end:]

    try:
        session_key = oaep_decrypt(enc_key, keypair, use_crt=use_crt)
    except ValueError as exc:
        raise ValueError(
            "Hybrid decryption failed: unable to unwrap session key."
        ) from exc

    if len(session_key) != AES_KEY_SIZE:
        raise ValueError("Hybrid decryption failed: invalid session key length.")

    aad = header + associated_data
    try:
        return AESGCM(session_key).decrypt(nonce, ct_and_tag, aad)
    except InvalidTag as exc:
        raise ValueError(
            "Hybrid decryption failed: authentication tag mismatch or corrupted ciphertext"
        ) from exc


def hybrid_encrypt_file(
    in_path: str | Path,
    out_path: str | Path,
    public_key: RSAPublicKey,
    associated_data: bytes = b"",
) -> None:
    """Encrypt a file using hybrid RSA-OAEP + AES-256-GCM."""
    plaintext = Path(in_path).read_bytes()
    envelope = hybrid_encrypt(plaintext, public_key, associated_data=associated_data)
    Path(out_path).write_bytes(envelope)


def hybrid_decrypt_file(
    in_path: str | Path,
    out_path: str | Path,
    keypair: RSAKeyPair,
    associated_data: bytes = b"",
    use_crt: bool = True,
) -> None:
    """Decrypt a file encrypted by :func:`hybrid_encrypt_file`."""
    envelope = Path(in_path).read_bytes()
    plaintext = hybrid_decrypt(
        envelope, keypair, associated_data=associated_data, use_crt=use_crt
    )
    Path(out_path).write_bytes(plaintext)

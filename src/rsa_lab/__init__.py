"""Educational RFC 8017 RSA cryptography library and CLI."""

from .hybrid import (
    hybrid_decrypt,
    hybrid_decrypt_file,
    hybrid_encrypt,
    hybrid_encrypt_file,
)
from .keys import DEFAULT_PUBLIC_EXPONENT, RSAKeyPair, RSAPublicKey, generate_keypair
from .math_utils import extended_gcd, generate_prime, is_prime, mod_inverse
from .oaep import max_oaep_message_length, oaep_decrypt, oaep_encrypt
from .pss import pss_sign, pss_verify

__all__ = [
    "DEFAULT_PUBLIC_EXPONENT",
    "RSAKeyPair",
    "RSAPublicKey",
    "extended_gcd",
    "generate_keypair",
    "generate_prime",
    "hybrid_decrypt",
    "hybrid_decrypt_file",
    "hybrid_encrypt",
    "hybrid_encrypt_file",
    "is_prime",
    "max_oaep_message_length",
    "mod_inverse",
    "oaep_decrypt",
    "oaep_encrypt",
    "pss_sign",
    "pss_verify",
]

__version__ = "2.0.0"

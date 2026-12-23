"""RSA key generation, serialization, and CRT-accelerated modular operations."""

from __future__ import annotations

import base64
import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .math_utils import generate_prime, mod_inverse

DEFAULT_PUBLIC_EXPONENT = 65537

_PUBLIC_HEADER = "-----BEGIN RSA LAB PUBLIC KEY-----"
_PUBLIC_FOOTER = "-----END RSA LAB PUBLIC KEY-----"
_PRIVATE_HEADER = "-----BEGIN RSA LAB PRIVATE KEY-----"
_PRIVATE_FOOTER = "-----END RSA LAB PRIVATE KEY-----"


def _encode_pem(payload: dict[str, Any], header: str, footer: str) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([header, *lines, footer, ""])


def _decode_pem(pem_text: str, header: str, footer: str) -> dict[str, Any]:
    lines = [line.strip() for line in pem_text.strip().splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != header or lines[-1] != footer:
        raise ValueError(f"Invalid PEM format: expected {header} ... {footer}.")
    b64 = "".join(lines[1:-1])
    try:
        raw = base64.b64decode(b64.encode("ascii"), validate=True)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted PEM key payload.") from exc
    if not isinstance(data, dict):
        raise ValueError("PEM key payload must decode to a JSON object.")
    return data


@dataclass(frozen=True)
class RSAPublicKey:
    """RSA public key containing modulus ``n`` and public exponent ``e``."""

    n: int
    e: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256(f"{self.n}:{self.e}".encode("ascii")).hexdigest()
        return digest[:16]

    def raw_encrypt(self, m: int) -> int:
        """Textbook RSAEP primitive: compute ``m^e mod n``."""
        if not (0 <= m < self.n):
            raise ValueError("Message representative out of range [0, n - 1].")
        return pow(m, self.e, self.n)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "rsa-lab-public-key",
            "version": 1,
            "n": hex(self.n)[2:],
            "e": hex(self.e)[2:],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RSAPublicKey:
        if data.get("type") != "rsa-lab-public-key":
            raise ValueError("Unexpected key type for RSAPublicKey.")
        try:
            n = int(data["n"], 16)
            e = int(data["e"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Invalid RSAPublicKey fields.") from exc
        if n <= 0 or e <= 1:
            raise ValueError("RSAPublicKey parameters out of valid range.")
        return cls(n=n, e=e)

    def to_pem(self) -> str:
        return _encode_pem(self.to_dict(), _PUBLIC_HEADER, _PUBLIC_FOOTER)

    @classmethod
    def from_pem(cls, pem_text: str) -> RSAPublicKey:
        return cls.from_dict(_decode_pem(pem_text, _PUBLIC_HEADER, _PUBLIC_FOOTER))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_pem(), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> RSAPublicKey:
        return cls.from_pem(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class RSAKeyPair:
    """RSA private keypair with precomputed Garner CRT parameters."""

    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def fingerprint(self) -> str:
        return self.public_key.fingerprint

    def raw_decrypt(self, c: int, use_crt: bool = True) -> int:
        """Textbook RSADP/RSASP1 primitive: compute ``c^d mod n``.

        Uses Garner's Chinese Remainder Theorem optimization by default,
        which is typically 3-4x faster than direct modular exponentiation.
        """
        if not (0 <= c < self.n):
            raise ValueError("Ciphertext representative out of range [0, n - 1].")
        if use_crt:
            m1 = pow(c % self.p, self.dp, self.p)
            m2 = pow(c % self.q, self.dq, self.q)
            h = (self.qinv * (m1 - m2)) % self.p
            return m2 + h * self.q
        return pow(c, self.d, self.n)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "rsa-lab-private-key",
            "version": 1,
            "n": hex(self.n)[2:],
            "e": hex(self.e)[2:],
            "d": hex(self.d)[2:],
            "p": hex(self.p)[2:],
            "q": hex(self.q)[2:],
            "dp": hex(self.dp)[2:],
            "dq": hex(self.dq)[2:],
            "qinv": hex(self.qinv)[2:],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RSAKeyPair:
        if data.get("type") != "rsa-lab-private-key":
            raise ValueError("Unexpected key type for RSAKeyPair.")
        fields = ("n", "e", "d", "p", "q", "dp", "dq", "qinv")
        try:
            values = {name: int(data[name], 16) for name in fields}
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Invalid RSAKeyPair fields.") from exc
        if values["n"] != values["p"] * values["q"]:
            raise ValueError("Inconsistent RSAKeyPair: n != p * q.")
        return cls(**values)

    def to_pem(self) -> str:
        return _encode_pem(self.to_dict(), _PRIVATE_HEADER, _PRIVATE_FOOTER)

    @classmethod
    def from_pem(cls, pem_text: str) -> RSAKeyPair:
        return cls.from_dict(_decode_pem(pem_text, _PRIVATE_HEADER, _PRIVATE_FOOTER))

    def save(self, private_path: str | Path, public_path: str | Path | None = None) -> None:
        Path(private_path).write_text(self.to_pem(), encoding="utf-8")
        if public_path is not None:
            self.public_key.save(public_path)

    @classmethod
    def load(cls, path: str | Path) -> RSAKeyPair:
        return cls.from_pem(Path(path).read_text(encoding="utf-8"))


def generate_keypair(
    bits: int = 2048,
    e: int = DEFAULT_PUBLIC_EXPONENT,
    rounds: int = 40,
    allow_small: bool = False,
) -> RSAKeyPair:
    """Generate an RSA keypair with exact modulus bit length ``bits``.

    By default enforces ``bits >= 512`` (set ``allow_small=True`` only for
    educational demos or tests) and uses the standard public exponent
    ``e = 65537``.
    """
    min_bits = 16 if allow_small else 512
    if bits < min_bits:
        raise ValueError(
            f"Key size must be at least {min_bits} bits "
            f"(got {bits}; pass allow_small=True only for demos/tests)."
        )
    if e < 3 or e % 2 == 0:
        raise ValueError("Public exponent e must be an odd integer >= 3.")

    p_bits = bits // 2
    q_bits = bits - p_bits
    min_diff = (1 << (p_bits - 100)) if bits >= 512 else 0

    while True:
        p = generate_prime(p_bits, rounds=rounds)
        if math.gcd(e, p - 1) != 1:
            continue

        q = generate_prime(q_bits, rounds=rounds)
        if p == q or math.gcd(e, q - 1) != 1:
            continue
        if min_diff and abs(p - q) <= min_diff:
            continue

        n = p * q
        if n.bit_length() != bits:
            continue

        phi_n = (p - 1) * (q - 1)
        if e >= phi_n:
            continue

        d = mod_inverse(e, phi_n)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = mod_inverse(q, p)
        return RSAKeyPair(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)

"""Number-theoretic primitives for RSA key generation and arithmetic."""

from __future__ import annotations

import math
import secrets


def _sieve_primes(limit: int = 10000) -> tuple[int, ...]:
    """Return all prime numbers strictly less than ``limit`` using a sieve."""
    if limit <= 2:
        return ()
    sieve = bytearray(b"\x01") * limit
    sieve[0:2] = b"\x00\x00"
    for p in range(2, int(limit**0.5) + 1):
        if sieve[p]:
            sieve[p * p : limit : p] = b"\x00" * ((limit - 1 - p * p) // p + 1)
    return tuple(i for i, is_p in enumerate(sieve) if is_p)


SMALL_PRIMES: tuple[int, ...] = _sieve_primes(10000)
_SMALL_PRIMES_SET: frozenset[int] = frozenset(SMALL_PRIMES)
_SMALL_PRIMES_PRODUCT: int = math.prod(SMALL_PRIMES)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Iterative Extended Euclidean Algorithm.

    Returns ``(gcd, x, y)`` such that ``a * x + b * y == gcd(a, b)``.
    """
    x0, x1 = 1, 0
    y0, y1 = 0, 1
    while b != 0:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def mod_inverse(a: int, m: int) -> int:
    """Return the multiplicative inverse of ``a`` modulo ``m``."""
    if m <= 0:
        raise ValueError("Modulus must be a positive integer.")
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"Modular inverse does not exist for a={a}, m={m} (gcd={gcd}).")
    return x % m


def is_prime(n: int, rounds: int = 40) -> bool:
    """Probabilistic primality test using small-prime filtering and Miller-Rabin.

    With ``rounds=40``, the probability that a composite number passes as prime
    is less than ``4^(-40) = 2^(-80)``.
    """
    if rounds < 1:
        raise ValueError("rounds must be at least 1.")
    if n < 2:
        return False

    if n <= SMALL_PRIMES[-1]:
        return n in _SMALL_PRIMES_SET
    if math.gcd(n, _SMALL_PRIMES_PRODUCT) != 1:
        return False

    # Write n - 1 = 2^r * d with d odd
    r = 0
    d = n - 1
    while (d & 1) == 0:
        r += 1
        d >>= 1

    # Witness loop using CSPRNG
    for i in range(rounds):
        a = 2 if i == 0 else secrets.randbelow(n - 3) + 2  # base 2, then uniform in [2, n - 2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int, rounds: int = 40) -> int:
    """Generate a cryptographically random probable prime of exact ``bits`` length.

    Sets the two highest bits so that the product of two ``bits``-bit primes is
    guaranteed to have exact bit length ``2 * bits`` (for even key sizes).
    """
    if bits < 8:
        raise ValueError("Prime bit length must be at least 8.")

    top_bits = (1 << (bits - 1)) | (1 << (bits - 2))
    while True:
        candidate = secrets.randbits(bits) | top_bits | 1
        if is_prime(candidate, rounds=rounds):
            return candidate

"""Tests for number-theoretic primitives in rsa_lab.math_utils."""

import pytest

from rsa_lab.math_utils import (
    SMALL_PRIMES,
    extended_gcd,
    generate_prime,
    is_prime,
    mod_inverse,
)


@pytest.mark.parametrize(
    ("a", "b", "expected_gcd"),
    [
        (48, 18, 6),
        (17, 13, 1),
        (101, 103, 1),
        (0, 5, 5),
        (252, 105, 21),
    ],
)
def test_extended_gcd(a: int, b: int, expected_gcd: int) -> None:
    g, x, y = extended_gcd(a, b)
    assert g == expected_gcd
    assert a * x + b * y == g


def test_mod_inverse_valid() -> None:
    for a, m in [(3, 11), (17, 3120), (65537, 1000003)]:
        inv = mod_inverse(a, m)
        assert 0 < inv < m
        assert (a * inv) % m == 1


def test_mod_inverse_non_coprime_raises() -> None:
    with pytest.raises(ValueError):
        mod_inverse(6, 9)


def test_mod_inverse_non_positive_modulus_raises() -> None:
    with pytest.raises(ValueError):
        mod_inverse(3, 0)


def test_is_prime_small_and_known() -> None:
    assert len(SMALL_PRIMES) == 1229
    assert SMALL_PRIMES[-1] == 9973

    for n in (-5, 0, 1, 4, 9, 15, 21, 100, 1001, 2047):
        assert not is_prime(n)

    for p in (2, 3, 5, 7, 11, 13, 1999, 2003, 104729, 2**61 - 1):
        assert is_prime(p)


@pytest.mark.parametrize("carmichael", [561, 1105, 1729, 2465, 2821])
def test_is_prime_rejects_carmichael_numbers(carmichael: int) -> None:
    assert not is_prime(carmichael)


@pytest.mark.parametrize("bits", [16, 64, 256, 512])
def test_generate_prime_exact_bit_length(bits: int) -> None:
    p = generate_prime(bits)
    assert p.bit_length() == bits
    assert p % 2 == 1
    assert is_prime(p)


def test_generate_prime_rejects_too_small() -> None:
    with pytest.raises(ValueError):
        generate_prime(7)

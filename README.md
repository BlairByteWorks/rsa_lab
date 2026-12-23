# rsa-lab

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![CI](https://github.com/BlairByteWorks/rsa_lab/actions/workflows/ci.yml/badge.svg)

A from-scratch Python **RSA cryptography library, CLI tool, and benchmarking suite** upgraded from a single-file university cryptography lab into a clean, tested RFC 8017 implementation with hybrid AES-256-GCM encryption.

> **Security disclaimer:** This repository is built for **educational and benchmarking purposes**. Pure-Python modular arithmetic is not constant-time and is vulnerable to timing/side-channel attacks. For production applications, use audited libraries such as [`cryptography`](https://cryptography.io/) / OpenSSL.

---

## Features

- **Cryptographically secure key generation**
  - Uses Python's `secrets` CSPRNG (replacing `random` / Mersenne Twister).
  - Standard public exponent `e = 65537`.
  - Pre-filters prime candidates with a single `math.gcd` against the product of all **1,229 primes below 10,000**, followed by **40 rounds of Miller-Rabin** (error probability `< 2^-80`).
  - Sets top two bits of each prime to guarantee exact modulus bit length (`n.bit_length() == bits`) and rejects `p, q` too close together to resist Fermat factorization.
- **Garner's Chinese Remainder Theorem (CRT)** optimization for private-key operations (typically **2.6–3.8× faster** than direct `c^d mod n`).
- **RFC 8017 RSAES-OAEP (SHA-256 / MGF1-SHA256)** randomized asymmetric encryption with uniform error handling and `hmac.compare_digest` hash verification.
- **RFC 8017 RSASSA-PSS (SHA-256 / MGF1-SHA256)** probabilistic digital signatures with configurable salt length.
- **Hybrid RSA-OAEP + AES-256-GCM** envelope encryption for arbitrarily large messages and files (with authenticated header + optional associated data).
- **PEM serialization** (save/load public & private keys with SHA-256 fingerprints).
- **CLI (`rsa-lab`)** with `demo`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`, and `benchmark` subcommands.
- **45 automated `pytest` tests** + GitHub Actions CI across Python 3.11 and 3.12.

---

## Performance Benchmarks

Measured on Python 3.12.7 (Windows 11) with `time.perf_counter()`, 3 trials per key size, `e = 65537`, 1,229-prime product-GCD filter, Miller-Rabin (`k = 40`), and Garner CRT. Raw data is stored in [`docs/benchmark_results.json`](docs/benchmark_results.json).

| Key Size | Key Generation (mean ± std) | OAEP Encrypt | OAEP Decrypt (CRT) | OAEP Decrypt (Std) | CRT Speedup | PSS Sign (CRT) | PSS Verify |
|---:|---:|---:|---:|---:|---:|---:|---:|
| **1024-bit** | 0.285 ± 0.150 s | 0.382 ms | 6.46 ms | 18.55 ms | **2.87×** | 5.96 ms | 0.312 ms |
| **2048-bit** | 1.534 ± 0.563 s | 0.477 ms | 21.15 ms | 56.07 ms | **2.65×** | 16.04 ms | 0.353 ms |
| **3072-bit** | 5.710 ± 1.104 s | 0.829 ms | 55.34 ms | 212.47 ms | **3.84×** | 58.29 ms | 1.641 ms |
| **4096-bit** | 14.695 ± 10.474 s | 1.400 ms | 128.60 ms | 412.70 ms | **3.21×** | 100.34 ms | 2.445 ms |

### Improvement vs. Original Lab 4 Script (4096-bit)

- **Key generation:** 46.76 s → **14.70 s** (**~3.2× faster**, even after increasing Miller-Rabin rounds from `k=10` to `k=40`).
- **Encryption:** 8,303 ms → **1.40 ms** (**~5,930× faster** by switching from a random large `e` and per-character encryption to `e = 65537` with whole-block OAEP).
- **Decryption:** 7,860 ms → **128.60 ms** (**~61× faster** with whole-block OAEP + Garner's CRT).

![RSA Performance Analysis](rsa_performance_analysis.png)

---

## Installation

```bash
git clone https://github.com/BlairByteWorks/rsa_lab.git
cd rsa_lab
pip install -e ".[dev]"
```

Requires Python **3.10+**.

---

## CLI Usage

```bash
# Run an end-to-end demo (keygen, OAEP, PSS, hybrid AES-256-GCM, CRT speedup)
rsa-lab demo --bits 2048 --message "Cryptography is Fun!"

# Generate a 2048-bit keypair
rsa-lab keygen --bits 2048 --out-private private.pem --out-public public.pem

# Hybrid-encrypt and decrypt a message (default mode: hybrid)
rsa-lab encrypt --key public.pem --text "hello world" --out secret.enc
rsa-lab decrypt --key private.pem --in-file secret.enc

# Direct RSA-OAEP mode (short messages only)
rsa-lab encrypt --key public.pem --mode oaep --text "short secret"

# Sign and verify a file with RSASSA-PSS-SHA256
rsa-lab sign --key private.pem --in-file document.txt --out document.sig
rsa-lab verify --key public.pem --in-file document.txt --sig-file document.sig

# Re-run performance benchmarks (pass 5120 as well if desired)
rsa-lab benchmark --sizes 1024 2048 3072 4096 --trials 3 --no-show
```

You can also invoke the CLI via `python -m rsa_lab ...`.

---

## Library API Example

```python
from rsa_lab import (
    generate_keypair,
    hybrid_decrypt,
    hybrid_encrypt,
    oaep_decrypt,
    oaep_encrypt,
    pss_sign,
    pss_verify,
)

keypair = generate_keypair(bits=2048)
pub = keypair.public_key

# RSA-OAEP (short messages)
ct = oaep_encrypt(b"session key material", pub)
assert oaep_decrypt(ct, keypair) == b"session key material"

# Hybrid RSA-OAEP + AES-256-GCM (arbitrary size + AAD)
envelope = hybrid_encrypt(b"large payload" * 10_000, pub, associated_data=b"v1")
assert hybrid_decrypt(envelope, keypair, associated_data=b"v1") == b"large payload" * 10_000

# RSASSA-PSS digital signature
sig = pss_sign(b"authentic message", keypair)
assert pss_verify(b"authentic message", sig, pub)
assert not pss_verify(b"tampered message", sig, pub)
```

---

## Project Structure

```text
rsa_lab/
├── .github/workflows/ci.yml      # GitHub Actions pytest CI (Python 3.11 & 3.12)
├── docs/benchmark_results.json   # Raw multi-trial benchmark metrics & metadata
├── src/rsa_lab/
│   ├── __init__.py               # Public package exports
│   ├── __main__.py               # python -m rsa_lab entrypoint
│   ├── math_utils.py             # Extended GCD, mod_inverse, sieve+GCD+Miller-Rabin
│   ├── keys.py                   # Keypair/public key generation, CRT, PEM serialization
│   ├── oaep.py                   # RFC 8017 MGF1 & RSAES-OAEP-SHA256
│   ├── pss.py                    # RFC 8017 RSASSA-PSS-SHA256
│   ├── hybrid.py                 # Hybrid RSA-OAEP + AES-256-GCM envelopes & files
│   ├── benchmark.py              # Multi-trial benchmarking & 2x2 matplotlib chart
│   └── cli.py                    # argparse CLI interface
├── tests/                        # 45 pytest unit & integration tests
├── pyproject.toml
├── requirements.txt
├── rsa_performance_analysis.png
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
pytest -v
```

---

## License

MIT License — see [LICENSE](LICENSE).

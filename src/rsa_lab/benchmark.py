"""Multi-trial RSA performance benchmarking and publication-grade visualization."""

from __future__ import annotations

import json
import platform
import statistics
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .keys import generate_keypair
from .oaep import oaep_decrypt, oaep_encrypt
from .pss import pss_sign, pss_verify


@dataclass(frozen=True)
class BenchmarkStats:
    """Aggregate timing statistics in seconds across multiple trials."""

    mean: float
    std: float
    min: float
    max: float
    trials: int

    @classmethod
    def from_samples(cls, samples: Sequence[float]) -> BenchmarkStats:
        return cls(
            mean=statistics.fmean(samples),
            std=statistics.stdev(samples) if len(samples) > 1 else 0.0,
            min=min(samples),
            max=max(samples),
            trials=len(samples),
        )


@dataclass(frozen=True)
class KeySizeBenchmark:
    """Benchmark results for a single RSA modulus bit size."""

    bits: int
    keygen: BenchmarkStats
    oaep_encrypt: BenchmarkStats
    oaep_decrypt_crt: BenchmarkStats
    oaep_decrypt_standard: BenchmarkStats
    pss_sign: BenchmarkStats
    pss_verify: BenchmarkStats
    crt_speedup: float


def run_benchmarks(
    key_sizes: Sequence[int] = (1024, 2048, 3072, 4096),
    trials: int = 3,
    message: bytes = b"RSA Performance Test",
    verbose: bool = True,
) -> list[KeySizeBenchmark]:
    """Run multi-trial RSA benchmarks across ``key_sizes`` using ``perf_counter``."""
    if trials < 1:
        raise ValueError("trials must be at least 1.")

    results: list[KeySizeBenchmark] = []

    if verbose:
        print("=" * 68, flush=True)
        print("RSA PERFORMANCE BENCHMARK SUITE (e=65537, Sieve+MR40, Garner CRT)", flush=True)
        print("=" * 68, flush=True)
        print(f"Key sizes: {list(key_sizes)} bits | Trials per size: {trials}", flush=True)
        print(f"Message:   {message!r}\n", flush=True)

    for bits in key_sizes:
        allow_small = bits < 512
        kg_samples: list[float] = []
        enc_samples: list[float] = []
        dec_crt_samples: list[float] = []
        dec_std_samples: list[float] = []
        sign_samples: list[float] = []
        verify_samples: list[float] = []

        # More inner iterations for fast public operations improve timing stability
        op_repeats = 10 if bits <= 2048 else 5

        for _ in range(trials):
            t0 = time.perf_counter()
            keypair = generate_keypair(bits=bits, allow_small=allow_small)
            kg_samples.append(time.perf_counter() - t0)

            pub = keypair.public_key

            t0 = time.perf_counter()
            ciphertext = b""
            for _ in range(op_repeats):
                ciphertext = oaep_encrypt(message, pub)
            enc_samples.append((time.perf_counter() - t0) / op_repeats)

            t0 = time.perf_counter()
            pt_crt = b""
            for _ in range(op_repeats):
                pt_crt = oaep_decrypt(ciphertext, keypair, use_crt=True)
            dec_crt_samples.append((time.perf_counter() - t0) / op_repeats)
            assert pt_crt == message, "CRT OAEP decryption verification failed!"

            t0 = time.perf_counter()
            pt_std = oaep_decrypt(ciphertext, keypair, use_crt=False)
            dec_std_samples.append(time.perf_counter() - t0)
            assert pt_std == message, "Standard OAEP decryption verification failed!"

            t0 = time.perf_counter()
            sig = b""
            for _ in range(op_repeats):
                sig = pss_sign(message, keypair, use_crt=True)
            sign_samples.append((time.perf_counter() - t0) / op_repeats)

            t0 = time.perf_counter()
            valid = False
            for _ in range(op_repeats):
                valid = pss_verify(message, sig, pub)
            verify_samples.append((time.perf_counter() - t0) / op_repeats)
            assert valid, "RSASSA-PSS signature verification failed!"

        kg_stats = BenchmarkStats.from_samples(kg_samples)
        enc_stats = BenchmarkStats.from_samples(enc_samples)
        dec_crt_stats = BenchmarkStats.from_samples(dec_crt_samples)
        dec_std_stats = BenchmarkStats.from_samples(dec_std_samples)
        sign_stats = BenchmarkStats.from_samples(sign_samples)
        verify_stats = BenchmarkStats.from_samples(verify_samples)
        speedup = (
            dec_std_stats.mean / dec_crt_stats.mean if dec_crt_stats.mean > 0 else 0.0
        )

        entry = KeySizeBenchmark(
            bits=bits,
            keygen=kg_stats,
            oaep_encrypt=enc_stats,
            oaep_decrypt_crt=dec_crt_stats,
            oaep_decrypt_standard=dec_std_stats,
            pss_sign=sign_stats,
            pss_verify=verify_stats,
            crt_speedup=speedup,
        )
        results.append(entry)

        if verbose:
            print(
                f"[{bits:4d}-bit] Keygen: {kg_stats.mean:7.3f} ± {kg_stats.std:6.3f} s | "
                f"OAEP Enc: {enc_stats.mean * 1e3:6.3f} ms | "
                f"Dec CRT: {dec_crt_stats.mean * 1e3:6.2f} ms | "
                f"Dec Std: {dec_std_stats.mean * 1e3:6.2f} ms ({speedup:.2f}x CRT) | "
                f"PSS Sign: {sign_stats.mean * 1e3:6.2f} ms | "
                f"PSS Verify: {verify_stats.mean * 1e3:6.3f} ms",
                flush=True,
            )

    return results


def save_results_json(
    results: Sequence[KeySizeBenchmark],
    path: str | Path,
) -> None:
    """Save benchmark results and environment metadata to JSON."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "public_exponent": 65537,
            "miller_rabin_rounds": 40,
            "sieve_limit": 10000,
        },
        "results": [asdict(item) for item in results],
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def plot_benchmarks(
    results: Sequence[KeySizeBenchmark],
    output_path: str | Path = "rsa_performance_analysis.png",
    show: bool = False,
) -> None:
    """Generate a 2x2 high-DPI benchmark chart from ``results``."""
    import matplotlib

    if not show:
        matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    labels = [str(r.bits) for r in results]
    x = list(range(len(results)))

    kg_mean = [r.keygen.mean for r in results]
    kg_std = [r.keygen.std for r in results]
    kg_ms = [r.keygen.mean * 1e3 for r in results]

    enc_ms = [r.oaep_encrypt.mean * 1e3 for r in results]
    dec_crt_ms = [r.oaep_decrypt_crt.mean * 1e3 for r in results]
    dec_std_ms = [r.oaep_decrypt_standard.mean * 1e3 for r in results]

    sign_ms = [r.pss_sign.mean * 1e3 for r in results]
    verify_ms = [r.pss_verify.mean * 1e3 for r in results]

    plt.rcParams.update({"font.size": 10})
    fig, axes = plt.subplots(2, 2, figsize=(13, 8.5))
    fig.suptitle(
        "RSA Performance Analysis — e=65537, Small-Prime Sieve, Miller-Rabin (k=40) & Garner CRT",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )

    # Panel 1: Key generation time (seconds) with ±std error bars
    ax = axes[0, 0]
    ax.errorbar(
        x,
        kg_mean,
        yerr=kg_std,
        fmt="o-",
        color="#2563eb",
        linewidth=2.2,
        markersize=7,
        capsize=4,
        label="Mean ± Std Dev",
    )
    ax.set_title("Key Generation Time vs Key Size")
    ax.set_xticks(x, labels)
    ax.set_xlabel("Key Size (bits)")
    ax.set_ylabel("Time (seconds)")
    ax.grid(True, alpha=0.3, linestyle="--")
    ax.legend(loc="upper left")

    # Panel 2: OAEP Encryption vs Decryption (Standard vs CRT)
    ax = axes[0, 1]
    ax.plot(x, dec_std_ms, "s--", color="#dc2626", linewidth=2.0, markersize=6, label="OAEP Decrypt (Standard)")
    ax.plot(x, dec_crt_ms, "o-", color="#16a34a", linewidth=2.2, markersize=7, label="OAEP Decrypt (Garner CRT)")
    ax.plot(x, enc_ms, "^-", color="#0ea5e9", linewidth=2.0, markersize=6, label="OAEP Encrypt (e=65537)")
    ax.set_title("OAEP Encrypt vs Decrypt (Standard vs CRT)")
    ax.set_xticks(x, labels)
    ax.set_xlabel("Key Size (bits)")
    ax.set_ylabel("Time (milliseconds)")
    ax.grid(True, alpha=0.3, linestyle="--")
    ax.legend(loc="upper left")

    # Panel 3: RSASSA-PSS Sign vs Verify
    ax = axes[1, 0]
    ax.plot(x, sign_ms, "o-", color="#9333ea", linewidth=2.2, markersize=7, label="PSS Sign (CRT)")
    ax.plot(x, verify_ms, "D-", color="#f59e0b", linewidth=2.0, markersize=6, label="PSS Verify (e=65537)")
    ax.set_title("RSASSA-PSS Sign vs Verify Time")
    ax.set_xticks(x, labels)
    ax.set_xlabel("Key Size (bits)")
    ax.set_ylabel("Time (milliseconds)")
    ax.grid(True, alpha=0.3, linestyle="--")
    ax.legend(loc="upper left")

    # Panel 4: All Operations (Log Scale)
    ax = axes[1, 1]
    ax.plot(x, kg_ms, "o-", color="#2563eb", linewidth=2.0, markersize=6, label="Key Generation")
    ax.plot(x, dec_std_ms, "s--", color="#dc2626", linewidth=1.8, markersize=5, label="OAEP Decrypt (Std)")
    ax.plot(x, dec_crt_ms, "o-", color="#16a34a", linewidth=1.8, markersize=5, label="OAEP Decrypt (CRT)")
    ax.plot(x, sign_ms, "^-", color="#9333ea", linewidth=1.8, markersize=5, label="PSS Sign (CRT)")
    ax.plot(x, enc_ms, "v-", color="#0ea5e9", linewidth=1.8, markersize=5, label="OAEP Encrypt")
    ax.plot(x, verify_ms, "D-", color="#f59e0b", linewidth=1.6, markersize=5, label="PSS Verify")
    ax.set_yscale("log")
    ax.set_title("All Operations Comparison (Log Scale)")
    ax.set_xticks(x, labels)
    ax.set_xlabel("Key Size (bits)")
    ax.set_ylabel("Time (milliseconds, log scale)")
    ax.grid(True, which="both", alpha=0.25, linestyle="--")
    ax.legend(loc="upper left", fontsize=8, ncol=2)

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    if show:
        plt.show()
    plt.close(fig)

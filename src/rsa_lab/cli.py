"""Command-line interface for rsa-lab."""

from __future__ import annotations

import argparse
import base64
import sys
import time
from pathlib import Path
from typing import Sequence

from .benchmark import plot_benchmarks, run_benchmarks, save_results_json
from .hybrid import hybrid_decrypt, hybrid_encrypt
from .keys import RSAKeyPair, RSAPublicKey, generate_keypair
from .oaep import oaep_decrypt, oaep_encrypt
from .pss import pss_sign, pss_verify


def _read_message_bytes(text: str | None, in_file: str | None) -> bytes:
    if text is not None:
        return text.encode("utf-8")
    if in_file is not None:
        return Path(in_file).read_bytes()
    raise ValueError("Either --text or --in-file must be provided.")


def _cmd_demo(args: argparse.Namespace) -> int:
    message = args.message.encode("utf-8")
    print(f"=== RSA Lab Demo ({args.bits}-bit key, e=65537) ===")

    t0 = time.perf_counter()
    keypair = generate_keypair(bits=args.bits, allow_small=args.bits < 512)
    kg_ms = (time.perf_counter() - t0) * 1e3
    pub = keypair.public_key
    print(f"Key generated in {kg_ms:.2f} ms | fingerprint: {pub.fingerprint}")

    # OAEP round-trip + CRT vs Standard comparison
    oaep_ct = oaep_encrypt(message, pub)
    t0 = time.perf_counter()
    pt_crt = oaep_decrypt(oaep_ct, keypair, use_crt=True)
    crt_ms = (time.perf_counter() - t0) * 1e3

    t0 = time.perf_counter()
    pt_std = oaep_decrypt(oaep_ct, keypair, use_crt=False)
    std_ms = (time.perf_counter() - t0) * 1e3
    speedup = std_ms / crt_ms if crt_ms > 0 else 0.0

    print(f"Original:    {args.message}")
    print(f"OAEP CT len: {len(oaep_ct)} bytes (hex preview: {oaep_ct.hex()[:32]}...)")
    print(f"OAEP Dec:    {pt_crt.decode('utf-8')} | match: {pt_crt == pt_std == message}")
    print(f"Decrypt ms:  CRT={crt_ms:.3f} ms | Standard={std_ms:.3f} ms ({speedup:.2f}x speedup)")

    # RSASSA-PSS round-trip
    sig = pss_sign(message, keypair)
    valid = pss_verify(message, sig, pub)
    tampered_valid = pss_verify(message + b"!", sig, pub)
    print(f"PSS Verify:  valid={valid} | tampered={tampered_valid}")

    # Hybrid RSA-OAEP + AES-256-GCM round-trip
    envelope = hybrid_encrypt(message, pub)
    recovered = hybrid_decrypt(envelope, keypair)
    print(
        f"Hybrid GCM:  envelope={len(envelope)} bytes | "
        f"recovered match={recovered == message}"
    )
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    keypair = generate_keypair(bits=args.bits, allow_small=args.bits < 512)
    keypair.save(args.out_private, args.out_public)
    print(
        f"Generated {keypair.bit_length}-bit RSA keypair "
        f"(fingerprint: {keypair.fingerprint})"
    )
    print(f"  Private key: {args.out_private}")
    print(f"  Public key:  {args.out_public}")
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    pub = RSAPublicKey.load(args.key)
    data = _read_message_bytes(args.text, args.in_file)
    if args.mode == "oaep":
        ct = oaep_encrypt(data, pub)
    else:
        ct = hybrid_encrypt(data, pub)

    if args.out:
        Path(args.out).write_bytes(ct)
        print(f"Encrypted ({args.mode}) {len(data)} bytes -> {args.out} ({len(ct)} bytes)")
    else:
        print(base64.b64encode(ct).decode("ascii"))
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    keypair = RSAKeyPair.load(args.key)
    if args.in_file is not None:
        ct = Path(args.in_file).read_bytes()
    else:
        ct = base64.b64decode(args.ciphertext_b64.encode("ascii"), validate=True)

    if args.mode == "oaep":
        pt = oaep_decrypt(ct, keypair)
    else:
        pt = hybrid_decrypt(ct, keypair)

    if args.out:
        Path(args.out).write_bytes(pt)
        print(f"Decrypted ({args.mode}) -> {args.out} ({len(pt)} bytes)")
    else:
        print(pt.decode("utf-8"))
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    keypair = RSAKeyPair.load(args.key)
    data = _read_message_bytes(args.text, args.in_file)
    sig = pss_sign(data, keypair)
    sig_b64 = base64.b64encode(sig).decode("ascii")
    if args.out:
        Path(args.out).write_text(sig_b64 + "\n", encoding="utf-8")
        print(f"Signature written to {args.out}")
    else:
        print(sig_b64)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    pub = RSAPublicKey.load(args.key)
    data = _read_message_bytes(args.text, args.in_file)
    if args.sig_file is not None:
        sig_b64 = Path(args.sig_file).read_text(encoding="utf-8").strip()
    else:
        sig_b64 = args.sig_b64.strip()
    sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)

    if pss_verify(data, sig, pub):
        print("Signature is VALID.")
        return 0
    print("Signature is INVALID.", file=sys.stderr)
    return 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    results = run_benchmarks(key_sizes=args.sizes, trials=args.trials, verbose=True)
    if args.out_json:
        save_results_json(results, args.out_json)
        print(f"\nBenchmark JSON saved to {args.out_json}")
    plot_benchmarks(results, output_path=args.out_chart, show=not args.no_show)
    print(f"Benchmark chart saved to {args.out_chart}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rsa-lab",
        description="Educational RFC 8017 RSA cryptography library, CLI, and benchmark suite.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # demo
    p_demo = sub.add_parser("demo", help="Run an end-to-end RSA OAEP, PSS, and hybrid AES-GCM demo.")
    p_demo.add_argument("--bits", type=int, default=1024, help="Key size in bits (default: 1024).")
    p_demo.add_argument(
        "--message",
        default="Cryptography is Fun!",
        help="Message to encrypt, sign, and verify.",
    )
    p_demo.set_defaults(func=_cmd_demo)

    # keygen
    p_kg = sub.add_parser("keygen", help="Generate an RSA keypair and save as PEM.")
    p_kg.add_argument("--bits", type=int, default=2048, help="Modulus bit size (default: 2048).")
    p_kg.add_argument("--out-private", default="private.pem", help="Output private key path.")
    p_kg.add_argument("--out-public", default="public.pem", help="Output public key path.")
    p_kg.set_defaults(func=_cmd_keygen)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt text or a file using hybrid AES-GCM or OAEP.")
    p_enc.add_argument("--key", required=True, help="Path to recipient public key PEM.")
    enc_src = p_enc.add_mutually_exclusive_group(required=True)
    enc_src.add_argument("--text", help="UTF-8 plaintext string to encrypt.")
    enc_src.add_argument("--in-file", help="Input file path to encrypt.")
    p_enc.add_argument("--out", help="Output file path (prints base64 to stdout if omitted).")
    p_enc.add_argument(
        "--mode",
        choices=("hybrid", "oaep"),
        default="hybrid",
        help="Encryption scheme (default: hybrid).",
    )
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Decrypt a file or base64 ciphertext.")
    p_dec.add_argument("--key", required=True, help="Path to private key PEM.")
    dec_src = p_dec.add_mutually_exclusive_group(required=True)
    dec_src.add_argument("--in-file", help="Input ciphertext file path.")
    dec_src.add_argument("--ciphertext-b64", help="Base64-encoded ciphertext string.")
    p_dec.add_argument("--out", help="Output file path (prints UTF-8 text to stdout if omitted).")
    p_dec.add_argument(
        "--mode",
        choices=("hybrid", "oaep"),
        default="hybrid",
        help="Encryption scheme (default: hybrid).",
    )
    p_dec.set_defaults(func=_cmd_decrypt)

    # sign
    p_sign = sub.add_parser("sign", help="Sign text or a file with RSASSA-PSS-SHA256.")
    p_sign.add_argument("--key", required=True, help="Path to private key PEM.")
    sign_src = p_sign.add_mutually_exclusive_group(required=True)
    sign_src.add_argument("--text", help="UTF-8 message string to sign.")
    sign_src.add_argument("--in-file", help="Input file path to sign.")
    p_sign.add_argument("--out", help="Output signature file path (base64).")
    p_sign.set_defaults(func=_cmd_sign)

    # verify
    p_ver = sub.add_parser("verify", help="Verify an RSASSA-PSS-SHA256 signature.")
    p_ver.add_argument("--key", required=True, help="Path to signer public key PEM.")
    ver_src = p_ver.add_mutually_exclusive_group(required=True)
    ver_src.add_argument("--text", help="UTF-8 message string to verify.")
    ver_src.add_argument("--in-file", help="Input file path to verify.")
    sig_src = p_ver.add_mutually_exclusive_group(required=True)
    sig_src.add_argument("--sig-file", help="Path to base64 signature file.")
    sig_src.add_argument("--sig-b64", help="Base64 signature string.")
    p_ver.set_defaults(func=_cmd_verify)

    # benchmark
    p_bm = sub.add_parser("benchmark", help="Benchmark RSA operations across key sizes.")
    p_bm.add_argument(
        "--sizes",
        nargs="+",
        type=int,
        default=[1024, 2048, 3072, 4096],
        help="Key sizes in bits (default: 1024 2048 3072 4096).",
    )
    p_bm.add_argument("--trials", type=int, default=3, help="Trials per key size (default: 3).")
    p_bm.add_argument(
        "--out-chart",
        default="rsa_performance_analysis.png",
        help="Output chart PNG path.",
    )
    p_bm.add_argument(
        "--out-json",
        default="docs/benchmark_results.json",
        help="Output benchmark JSON path.",
    )
    p_bm.add_argument(
        "--no-show",
        action="store_true",
        help="Do not open an interactive matplotlib window.",
    )
    p_bm.set_defaults(func=_cmd_benchmark)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

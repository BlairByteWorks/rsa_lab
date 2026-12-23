"""Tests for the rsa_lab command-line interface."""

import json
from pathlib import Path

from rsa_lab.cli import main


def test_cli_demo(capsys) -> None:
    rc = main(["demo", "--bits", "1024", "--message", "CLI test"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "match: True" in out
    assert "valid=True | tampered=False" in out
    assert "recovered match=True" in out


def test_cli_keygen_encrypt_decrypt_and_sign_verify(tmp_path: Path, capsys) -> None:
    priv = tmp_path / "private.pem"
    pub = tmp_path / "public.pem"
    plain = tmp_path / "message.txt"
    plain.write_text("Hello from rsa-lab CLI!", encoding="utf-8")

    assert main(["keygen", "--bits", "1024", "--out-private", str(priv), "--out-public", str(pub)]) == 0
    assert priv.exists() and pub.exists()
    capsys.readouterr()

    # Hybrid text encrypt/decrypt via stdout
    assert main(["encrypt", "--key", str(pub), "--text", "secret text"]) == 0
    ct_b64 = capsys.readouterr().out.strip()
    assert main(["decrypt", "--key", str(priv), "--ciphertext-b64", ct_b64]) == 0
    assert capsys.readouterr().out.strip() == "secret text"

    # Hybrid file encrypt/decrypt
    enc_file = tmp_path / "message.enc"
    dec_file = tmp_path / "message.dec"
    assert main(["encrypt", "--key", str(pub), "--in-file", str(plain), "--out", str(enc_file)]) == 0
    assert main(["decrypt", "--key", str(priv), "--in-file", str(enc_file), "--out", str(dec_file)]) == 0
    assert dec_file.read_text(encoding="utf-8") == "Hello from rsa-lab CLI!"
    capsys.readouterr()

    # OAEP mode round-trip
    assert main(["encrypt", "--key", str(pub), "--mode", "oaep", "--text", "short"]) == 0
    oaep_b64 = capsys.readouterr().out.strip()
    assert main(["decrypt", "--key", str(priv), "--mode", "oaep", "--ciphertext-b64", oaep_b64]) == 0
    assert capsys.readouterr().out.strip() == "short"

    # PSS sign and verify
    sig_file = tmp_path / "message.sig"
    assert main(["sign", "--key", str(priv), "--in-file", str(plain), "--out", str(sig_file)]) == 0
    assert main(["verify", "--key", str(pub), "--in-file", str(plain), "--sig-file", str(sig_file)]) == 0

    tampered = tmp_path / "tampered.txt"
    tampered.write_text("Tampered message!", encoding="utf-8")
    assert main(["verify", "--key", str(pub), "--in-file", str(tampered), "--sig-file", str(sig_file)]) == 1


def test_cli_benchmark_writes_outputs(tmp_path: Path) -> None:
    chart = tmp_path / "chart.png"
    stats = tmp_path / "results.json"
    rc = main(
        [
            "benchmark",
            "--sizes",
            "768",
            "1024",
            "--trials",
            "1",
            "--out-chart",
            str(chart),
            "--out-json",
            str(stats),
            "--no-show",
        ]
    )
    assert rc == 0
    assert chart.exists() and chart.stat().st_size > 0
    data = json.loads(stats.read_text(encoding="utf-8"))
    assert len(data["results"]) == 2
    assert data["results"][0]["bits"] == 768
    assert data["results"][1]["bits"] == 1024

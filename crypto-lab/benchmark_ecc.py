"""Micro-benchmarks comparing RSA-3072 vs NIST P-256 vs Curve25519/Ed25519 and AEAD.

Outputs formatted comparison tables and writes structured metrics to docs/benchmark-results.json
for direct citation in Chapter 4 of the graduation thesis.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ITERATIONS = 1000
RSA_KEYGEN_ITERS = 30
OUTPUT_JSON = Path(__file__).resolve().parent.parent / "docs" / "benchmark-results.json"


def measure_op(fn: Callable[[], object], iterations: int, warmup: int = 20) -> Dict[str, float]:
    """Benchmarks fn with warm-up iterations and returns mean/median/p95 in ms."""
    for _ in range(min(warmup, iterations)):
        fn()
    samples_ms: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    samples_ms.sort()
    p95_idx = min(len(samples_ms) - 1, int(0.95 * len(samples_ms)))
    return {
        "iterations": float(iterations),
        "mean_ms": round(statistics.mean(samples_ms), 4),
        "median_ms": round(statistics.median(samples_ms), 4),
        "p95_ms": round(samples_ms[p95_idx], 4),
    }


def benchmark_asymmetric() -> Dict[str, Dict[str, object]]:
    """Measures KeyGen, ECDH, Sign, Verify, and artifact sizes."""
    sample_msg = b"ECC E2EE Thesis Benchmark Payload (64 bytes minimum sample)"

    # Curve25519 / Ed25519
    x_a = x25519.X25519PrivateKey.generate()
    x_b_pub = x25519.X25519PrivateKey.generate().public_key()
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    ed_sig = ed_priv.sign(sample_msg)

    curve25519_res = {
        "keygen": measure_op(x25519.X25519PrivateKey.generate, ITERATIONS),
        "ecdh": measure_op(lambda: x_a.exchange(x_b_pub), ITERATIONS),
        "sign": measure_op(lambda: ed_priv.sign(sample_msg), ITERATIONS),
        "verify": measure_op(lambda: ed_pub.verify(ed_sig, sample_msg), ITERATIONS),
        "public_key_bytes": 32,
        "signature_bytes": len(ed_sig),
    }

    # NIST P-256
    p_a = ec.generate_private_key(ec.SECP256R1())
    p_b_pub = ec.generate_private_key(ec.SECP256R1()).public_key()
    p_pub = p_a.public_key()
    p_sig = p_a.sign(sample_msg, ec.ECDSA(hashes.SHA256()))
    p_spki_len = len(
        p_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )

    p256_res = {
        "keygen": measure_op(lambda: ec.generate_private_key(ec.SECP256R1()), ITERATIONS),
        "ecdh": measure_op(lambda: p_a.exchange(ec.ECDH(), p_b_pub), ITERATIONS),
        "sign": measure_op(lambda: p_a.sign(sample_msg, ec.ECDSA(hashes.SHA256())), ITERATIONS),
        "verify": measure_op(lambda: p_pub.verify(p_sig, sample_msg, ec.ECDSA(hashes.SHA256())), ITERATIONS),
        "public_key_raw_bytes": 65,
        "public_key_spki_bytes": p_spki_len,
        "signature_der_bytes": len(p_sig),
    }

    # RSA-3072 baseline (128-bit NIST equivalent)
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    rsa_pub = rsa_priv.public_key()
    rsa_sig = rsa_priv.sign(
        sample_msg,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    rsa_spki_len = len(
        rsa_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )

    rsa_res = {
        "keygen": measure_op(lambda: rsa.generate_private_key(65537, 3072), RSA_KEYGEN_ITERS, warmup=3),
        "sign": measure_op(
            lambda: rsa_priv.sign(
                sample_msg,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            ),
            200,
            warmup=10,
        ),
        "verify": measure_op(
            lambda: rsa_pub.verify(
                rsa_sig,
                sample_msg,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            ),
            ITERATIONS,
        ),
        "public_key_spki_bytes": rsa_spki_len,
        "signature_bytes": len(rsa_sig),
    }

    return {
        "curve25519_ed25519": curve25519_res,
        "nist_p256": p256_res,
        "rsa_3072": rsa_res,
    }


def benchmark_aead() -> Dict[str, Dict[str, Dict[str, float]]]:
    """Measures AES-256-GCM vs ChaCha20-Poly1305 across 64 B, 1 KB, and 16 KB."""
    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"ECC-CHAT-AAD-v1"
    aes = AESGCM(key)
    cha = ChaCha20Poly1305(key)
    results: Dict[str, Dict[str, Dict[str, float]]] = {}

    for label, size in [("64B", 64), ("1KB", 1024), ("16KB", 16 * 1024)]:
        payload = os.urandom(size)
        aes_m = measure_op(lambda p=payload: aes.encrypt(nonce, p, aad), ITERATIONS)
        cha_m = measure_op(lambda p=payload: cha.encrypt(nonce, p, aad), ITERATIONS)
        results[label] = {
            "aes_256_gcm": {
                **aes_m,
                "throughput_mb_s": round((size / (1024 * 1024)) / (aes_m["mean_ms"] / 1000.0), 2),
            },
            "chacha20_poly1305": {
                **cha_m,
                "throughput_mb_s": round((size / (1024 * 1024)) / (cha_m["mean_ms"] / 1000.0), 2),
            },
        }
    return results


def main() -> None:
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "processor": platform.processor() or "x86_64",
        },
        "asymmetric": benchmark_asymmetric(),
        "aead": benchmark_aead(),
    }
    OUTPUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")

    asym = report["asymmetric"]
    print("=== ECC vs RSA-3072 Micro-Benchmark Summary (mean ms) ===")
    for name, metrics in asym.items():
        kg = metrics["keygen"]["mean_ms"]  # type: ignore[index]
        sg = metrics["sign"]["mean_ms"]  # type: ignore[index]
        vf = metrics["verify"]["mean_ms"]  # type: ignore[index]
        print(f"  {name:20s} | KeyGen: {kg:8.4f} ms | Sign: {sg:7.4f} ms | Verify: {vf:7.4f} ms")
    print(f"Saved structured benchmark report to {OUTPUT_JSON}")


if __name__ == "__main__":
    main()

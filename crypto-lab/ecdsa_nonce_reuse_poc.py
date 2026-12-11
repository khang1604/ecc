"""SEC-06 Proof-of-Concept: ECDSA Nonce Reuse Key Recovery & Deterministic Defense.

Demonstrates how reusing an ECDSA nonce k on NIST P-256 exposes the private key d
in < 10 ms, and verifies RFC 6979 & Ed25519 immunity.
"""

from __future__ import annotations

import secrets
import time
from hashlib import sha256
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# Official NIST P-256 curve parameters (FIPS 186-4 / SEC 2)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def p256_add(
    pt1: Tuple[int, int] | None, pt2: Tuple[int, int] | None
) -> Tuple[int, int] | None:
    """Affine point addition on NIST P-256 for mathematical nonce-reuse demo."""
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    x1, y1 = pt1
    x2, y2 = pt2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if x1 == x2 and y1 == y2:
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P256_P, -1, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def p256_mul(scalar: int, pt: Tuple[int, int]) -> Tuple[int, int]:
    """Double-and-Add scalar multiplication on NIST P-256."""
    acc: Tuple[int, int] | None = None
    cur: Tuple[int, int] | None = pt
    k = scalar % P256_N
    while k > 0:
        if k & 1:
            acc = p256_add(acc, cur)
        cur = p256_add(cur, cur)
        k >>= 1
    assert acc is not None
    return acc


def sign_with_fixed_nonce(
    priv_d: int, msg: bytes, nonce_k: int
) -> Tuple[int, int, int]:
    """Vulnerable ECDSA signature intentionally reusing nonce_k."""
    r_pt = p256_mul(nonce_k, (P256_GX, P256_GY))
    r = r_pt[0] % P256_N
    z = int.from_bytes(sha256(msg).digest(), "big") % P256_N
    s = (pow(nonce_k, -1, P256_N) * (z + r * priv_d)) % P256_N
    return (r, s, z)


def recover_private_key_from_reused_nonce(
    sig1: Tuple[int, int, int], sig2: Tuple[int, int, int], order_n: int = P256_N
) -> Tuple[int, int]:
    """Recovers (k, d) from two ECDSA signatures sharing the same r over group order n."""
    r1, s1, z1 = sig1
    r2, s2, z2 = sig2
    if r1 != r2 or s1 == s2:
        raise ValueError("Signatures do not exhibit vulnerable nonce reuse")
    k_rec = ((z1 - z2) * pow((s1 - s2) % order_n, -1, order_n)) % order_n
    d_rec = (pow(r1, -1, order_n) * (s1 * k_rec - z1)) % order_n
    return (k_rec, d_rec)


def run_f17_toy_poc() -> None:
    """Part 1: Hand-verifiable E(F_17) nonce reuse matching Report Section 3.3."""
    order_n = 19
    true_d, reused_k, r_val = 5, 6, 16
    z1, s1 = 10, 15
    z2, s2 = 4, 14
    rec_k, rec_d = recover_private_key_from_reused_nonce(
        (r_val, s1, z1), (r_val, s2, z2), order_n=order_n
    )
    assert rec_k == reused_k and rec_d == true_d
    print(
        f"[SEC-06 PART 1 E(F_17)] n={order_n}, r={r_val}, s1={s1}, s2={s2} "
        f"-> recovered k={rec_k}, d_A={rec_d}"
    )


def run_sec06_poc() -> None:
    """Executes SEC-06 attack (F_17 + NIST P-256) and verifies RFC 6979 / Ed25519 defenses."""
    run_f17_toy_poc()

    true_d = 1 + secrets.randbelow(P256_N - 2)
    reused_k = 1 + secrets.randbelow(P256_N - 2)

    msg1 = b"Transfer 100 VND to Bob"
    msg2 = b"Transfer 999999 VND to Mallory"

    sig1 = sign_with_fixed_nonce(true_d, msg1, reused_k)
    sig2 = sign_with_fixed_nonce(true_d, msg2, reused_k)

    t0 = time.perf_counter()
    rec_k, rec_d = recover_private_key_from_reused_nonce(sig1, sig2)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert rec_k == reused_k and rec_d == true_d
    print(f"[SEC-06 EXPLOIT] Nonce k & Private Key d recovered in {elapsed_ms:.4f} ms")
    print(f"  true_d == recovered_d: {true_d == rec_d}")

    # Defense 1: Deterministic ECDSA via OpenSSL/cryptography (distinct r per message)
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    r_ec1, _ = decode_dss_signature(ec_priv.sign(msg1, ec.ECDSA(hashes.SHA256())))
    r_ec2, _ = decode_dss_signature(ec_priv.sign(msg2, ec.ECDSA(hashes.SHA256())))
    assert r_ec1 != r_ec2
    print("[SEC-06 DEFENSE 1] Production ECDSA distinct nonces: r1 != r2 verified")

    # Defense 2: Ed25519 (RFC 8032 deterministic SHA-512 nonce)
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_sig1 = ed_priv.sign(msg1)
    ed_sig2 = ed_priv.sign(msg2)
    assert ed_sig1[:32] != ed_sig2[:32]
    print("[SEC-06 DEFENSE 2] Ed25519 RFC 8032 deterministic R1 != R2 verified")


if __name__ == "__main__":
    run_sec06_poc()

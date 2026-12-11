"""Pure-Python finite-field Elliptic Curve math, ECDH, and ECDSA demonstration.

Implements Short Weierstrass curve arithmetic over F_p (y^2 = x^3 + a*x + b mod p)
strictly for educational presentation in crypto-lab/. Never import into production.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]  # None represents the Point at Infinity (O)


@dataclass(frozen=True)
class ToyCurve:
    name: str
    p: int
    a: int
    b: int
    g: Tuple[int, int]
    n: int


def mod_inverse(value: int, modulus: int) -> int:
    """Computes modular inverse via Extended Euclidean Algorithm."""
    old_r, r = value % modulus, modulus
    old_s, s = 1, 0
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError(f"Inverse does not exist for {value} mod {modulus}")
    return old_s % modulus


def is_on_curve(curve: ToyCurve, point: Point) -> bool:
    """Checks point validity against y^2 === x^3 + ax + b (mod p)."""
    if point is None:
        return True
    x, y = point
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    lhs = (y * y) % curve.p
    rhs = (x * x * x + curve.a * x + curve.b) % curve.p
    return lhs == rhs


def point_add(curve: ToyCurve, p_pt: Point, q_pt: Point) -> Point:
    """Adds two points on the Short Weierstrass curve over F_p."""
    if p_pt is None:
        return q_pt
    if q_pt is None:
        return p_pt

    x1, y1 = p_pt
    x2, y2 = q_pt
    if x1 == x2 and (y1 + y2) % curve.p == 0:
        return None

    if x1 == x2 and y1 == y2:
        lam = ((3 * x1 * x1 + curve.a) * mod_inverse(2 * y1, curve.p)) % curve.p
    else:
        lam = ((y2 - y1) * mod_inverse(x2 - x1, curve.p)) % curve.p

    x3 = (lam * lam - x1 - x2) % curve.p
    y3 = (lam * (x1 - x3) - y1) % curve.p
    return (x3, y3)


def scalar_mult_trace(
    curve: ToyCurve, scalar: int, point: Point
) -> Tuple[Point, list[str]]:
    """Computes scalar * point using Double-and-Add while recording bit steps."""
    result: Point = None
    addend: Point = point
    steps: list[str] = []
    bits = bin(scalar)[2:]

    for idx, bit in enumerate(reversed(bits)):
        action = "ADD" if bit == "1" else "SKIP"
        if bit == "1":
            result = point_add(curve, result, addend)
        steps.append(f"bit[{idx}]={bit} ({action}) -> R={result}")
        addend = point_add(curve, addend, addend)
    return result, steps


def toy_ecdsa_sign(
    curve: ToyCurve, priv_d: int, message: bytes, nonce_k: int
) -> Tuple[int, int]:
    """Produces a toy ECDSA signature (r, s) on small prime order n."""
    r_pt, _ = scalar_mult_trace(curve, nonce_k, curve.g)
    assert r_pt is not None
    r = r_pt[0] % curve.n
    z = int.from_bytes(sha256(message).digest(), "big") % curve.n
    s = (mod_inverse(nonce_k, curve.n) * (z + r * priv_d)) % curve.n
    return (r, s)


def toy_ecdsa_verify(
    curve: ToyCurve, pub_q: Point, message: bytes, sig: Tuple[int, int]
) -> bool:
    """Verifies a toy ECDSA signature (r, s)."""
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    z = int.from_bytes(sha256(message).digest(), "big") % curve.n
    w = mod_inverse(s, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    p1, _ = scalar_mult_trace(curve, u1, curve.g)
    p2, _ = scalar_mult_trace(curve, u2, pub_q)
    check = point_add(curve, p1, p2)
    return check is not None and (check[0] % curve.n) == r


def run_demo() -> None:
    """Runs F_17 (matching Doc 2 hand-worked vectors) and F_97 mathematical demonstrations."""
    curve_f17 = ToyCurve("E(F_17): y^2 = x^3 + 2x + 2", p=17, a=2, b=2, g=(5, 1), n=19)
    curve_f97 = ToyCurve("E(F_97): y^2 = x^3 + 2x + 3", p=97, a=2, b=3, g=(3, 6), n=5)

    p2, _ = scalar_mult_trace(curve_f17, 2, curve_f17.g)
    p3, _ = scalar_mult_trace(curve_f17, 3, curve_f17.g)
    p19, _ = scalar_mult_trace(curve_f17, 19, curve_f17.g)
    assert p2 == (6, 3) and p3 == (10, 6) and p19 is None

    for curve, priv_a, priv_b, k_demo in [
        (curve_f17, 5, 7, 6),
        (curve_f97, 2, 3, 4),
    ]:
        print(f"=== {curve.name} | G={curve.g}, n={curve.n} ===")
        assert is_on_curve(curve, curve.g)
        pub_a, steps_a = scalar_mult_trace(curve, priv_a, curve.g)
        pub_b, _ = scalar_mult_trace(curve, priv_b, curve.g)
        shared_ab, _ = scalar_mult_trace(curve, priv_a, pub_b)
        shared_ba, _ = scalar_mult_trace(curve, priv_b, pub_a)
        assert shared_ab == shared_ba and is_on_curve(curve, shared_ab)

        if curve.p == 17:
            assert pub_a == (9, 16) and pub_b == (0, 6) and shared_ab == (10, 11)
            print(f"Checkpoints: 2*G={p2}, 3*G={p3}, 19*G={p19} (Point at Infinity O)")

        print("Double-and-Add trace for d_A * G:")
        for line in steps_a:
            print(f"  {line}")
        print(f"d_A={priv_a}, Q_A={pub_a}, d_B={priv_b}, Q_B={pub_b}, ECDH Shared={shared_ab}")

        sample_msg = b"ECC E2EE Thesis Math Demo"
        sig = toy_ecdsa_sign(curve, priv_a, sample_msg, nonce_k=k_demo)
        verified = toy_ecdsa_verify(curve, pub_a, sample_msg, sig)
        assert verified
        print(f"ECDSA Sig = {sig}, Verify = {verified}\n")


if __name__ == "__main__":
    run_demo()

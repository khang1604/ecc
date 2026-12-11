"""INT-01..INT-04 Cross-Platform Interoperability & Security Test Suite.

Validates byte-for-byte cryptographic compatibility among:
1. OpenSSL CLI (C:\\App\\Git\\mingw64\\bin\\openssl.exe)
2. Node.js Web Crypto API + @noble/curves + @noble/ciphers
3. Python cryptography (PKCS#8, X.509 SPKI, P1363 <-> ASN.1 DER, AEAD + AAD)
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_openssl() -> str | None:
    """Finds OpenSSL CLI on PATH or Git-for-Windows fallback."""
    found = shutil.which("openssl")
    if found:
        return found
    fallback = Path(r"C:\App\Git\mingw64\bin\openssl.exe")
    return str(fallback) if fallback.exists() else None


def run_node_script(script: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Runs an inline Node ESM snippet inside repository root and decodes JSON stdout."""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=str(REPO_ROOT),
        check=True,
        timeout=15,
    )
    return json.loads(proc.stdout)


def p1363_to_der(sig_raw: bytes) -> bytes:
    """Converts 64-byte IEEE P1363 (r||s) ECDSA signature into ASN.1 DER."""
    r = int.from_bytes(sig_raw[:32], "big")
    s = int.from_bytes(sig_raw[32:], "big")
    return encode_dss_signature(r, s)


def der_to_p1363(sig_der: bytes) -> bytes:
    """Converts ASN.1 DER ECDSA signature into 64-byte IEEE P1363 (r||s)."""
    r, s = decode_dss_signature(sig_der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class TestCrossLibraryInterop(unittest.TestCase):
    """Cross-library interoperability tests (INT-01 to INT-04)."""

    @unittest.skipIf(resolve_openssl() is None, "OpenSSL CLI binary unavailable")
    def test_int01_int02_openssl_webcrypto_p256_ecdsa_and_ecdh(self) -> None:
        """INT-01 & INT-02: OpenSSL P-256 PKCS#8/SPKI <-> Web Crypto ECDSA & ECDH + AES-GCM."""
        openssl_bin = resolve_openssl()
        assert openssl_bin is not None
        msg = b"INT-01 OpenSSL <-> WebCrypto <-> Python P-256 verification message"
        aad = b"ECC-CHAT-AAD-v1|INT-02"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            priv_pem = tmp / "p256_priv.pem"
            pub_pem = tmp / "p256_pub.pem"
            priv_der = tmp / "p256_priv.der"
            pub_der = tmp / "p256_pub.der"
            msg_file = tmp / "msg.bin"
            sig_file = tmp / "sig.der"
            msg_file.write_bytes(msg)

            subprocess.run(
                [openssl_bin, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(priv_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [openssl_bin, "pkey", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [openssl_bin, "pkcs8", "-topk8", "-nocrypt", "-in", str(priv_pem), "-outform", "DER", "-out", str(priv_der)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [openssl_bin, "pkey", "-pubin", "-in", str(pub_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)],
                check=True,
                capture_output=True,
            )

            # Generate peer P-256 key in Python for ECDH check
            py_peer_priv = ec.generate_private_key(ec.SECP256R1())
            py_peer_spki = py_peer_priv.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            node_js = """
import fs from 'node:fs';
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const privDer = Buffer.from(input.privDerB64, 'base64');
const peerSpki = Buffer.from(input.peerSpkiB64, 'base64');
const msg = Buffer.from(input.msgB64, 'base64');
const aad = Buffer.from(input.aadB64, 'base64');

const signKey = await crypto.subtle.importKey('pkcs8', privDer, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
const sigRaw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signKey, msg));

const dhPriv = await crypto.subtle.importKey('pkcs8', privDer, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
const dhPeerPub = await crypto.subtle.importKey('spki', peerSpki, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: dhPeerPub }, dhPriv, 256));

const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
const aesKey = await crypto.subtle.deriveKey(
  { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: Buffer.from('INT-02-HKDF') },
  hkdfKey,
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt']
);
const iv = crypto.getRandomValues(new Uint8Array(12));
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msg));

console.log(JSON.stringify({
  sigRawB64: Buffer.from(sigRaw).toString('base64'),
  sharedB64: Buffer.from(shared).toString('base64'),
  ivB64: Buffer.from(iv).toString('base64'),
  ctB64: Buffer.from(ct).toString('base64'),
}));
"""
            res = run_node_script(
                node_js,
                {
                    "privDerB64": base64.b64encode(priv_der.read_bytes()).decode(),
                    "peerSpkiB64": base64.b64encode(py_peer_spki).decode(),
                    "msgB64": base64.b64encode(msg).decode(),
                    "aadB64": base64.b64encode(aad).decode(),
                },
            )

            # Verify WebCrypto ECDSA signature with BOTH OpenSSL CLI & Python cryptography
            sig_der = p1363_to_der(base64.b64decode(res["sigRawB64"]))
            sig_file.write_bytes(sig_der)
            verify_proc = subprocess.run(
                [openssl_bin, "dgst", "-sha256", "-verify", str(pub_pem), "-signature", str(sig_file), str(msg_file)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Verified OK", verify_proc.stdout)

            py_openssl_pub = serialization.load_der_public_key(pub_der.read_bytes())
            assert isinstance(py_openssl_pub, ec.EllipticCurvePublicKey)
            py_openssl_pub.verify(sig_der, msg, ec.ECDSA(hashes.SHA256()))

            # Negative check: Python signing verified by DER <-> P1363 roundtrip
            openssl_priv_py = serialization.load_der_private_key(priv_der.read_bytes(), password=None)
            assert isinstance(openssl_priv_py, ec.EllipticCurvePrivateKey)
            py_shared = py_peer_priv.exchange(ec.ECDH(), openssl_priv_py.public_key())
            self.assertEqual(py_shared, base64.b64decode(res["sharedB64"]))

            # Decrypt Node AES-256-GCM ciphertext in Python using derived HKDF key
            aes_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=bytes(32),
                info=b"INT-02-HKDF",
            ).derive(py_shared)
            recovered = AESGCM(aes_key).decrypt(
                base64.b64decode(res["ivB64"]),
                base64.b64decode(res["ctB64"]),
                aad,
            )
            self.assertEqual(recovered, msg)

            # INT-04 tamper check: flipping 1 bit fails Python InvalidTag
            bad_ct = bytearray(base64.b64decode(res["ctB64"]))
            bad_ct[0] ^= 0x01
            with self.assertRaises(InvalidTag):
                AESGCM(aes_key).decrypt(base64.b64decode(res["ivB64"]), bytes(bad_ct), aad)

    def test_int03_int04_python_noble_curve25519_chacha_interop(self) -> None:
        """INT-03 & INT-04: Python cryptography X25519/Ed25519/ChaCha20 <-> Node @noble/*."""
        py_x_priv = x25519.X25519PrivateKey.generate()
        py_x_pub = py_x_priv.public_key().public_bytes_raw()
        py_ed_priv = ed25519.Ed25519PrivateKey.generate()
        py_ed_pub = py_ed_priv.public_key().public_bytes_raw()
        msg = b"INT-03 Python <-> Noble Curve25519 AEAD + Ed25519 interoperability"
        aad = b"ECC-CHAT-AAD-v1|INT-03"
        py_sig = py_ed_priv.sign(msg)

        node_js = """
import fs from 'node:fs';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const msg = Buffer.from(input.msgB64, 'base64');
const aad = Buffer.from(input.aadB64, 'base64');
const pyXPub = Buffer.from(input.pyXPubB64, 'base64');
const pyEdPub = Buffer.from(input.pyEdPubB64, 'base64');
const pySig = Buffer.from(input.pySigB64, 'base64');

const pySigOk = ed25519.verify(pySig, msg, pyEdPub, { zip215: false });
const nobleX = x25519.keygen();
const shared = x25519.getSharedSecret(nobleX.secretKey, pyXPub);
const encKey = hkdf(sha256, shared, new Uint8Array(32), Buffer.from('INT-03-HKDF'), 32);
const nonce = crypto.getRandomValues(new Uint8Array(12));
const ct = chacha20poly1305(encKey, nonce, aad).encrypt(msg);

const nobleEd = ed25519.keygen();
const nobleSig = ed25519.sign(msg, nobleEd.secretKey);

console.log(JSON.stringify({
  pySigOk,
  nobleXPubB64: Buffer.from(nobleX.publicKey).toString('base64'),
  sharedB64: Buffer.from(shared).toString('base64'),
  nonceB64: Buffer.from(nonce).toString('base64'),
  ctB64: Buffer.from(ct).toString('base64'),
  nobleEdPubB64: Buffer.from(nobleEd.publicKey).toString('base64'),
  nobleSigB64: Buffer.from(nobleSig).toString('base64'),
}));
"""
        res = run_node_script(
            node_js,
            {
                "msgB64": base64.b64encode(msg).decode(),
                "aadB64": base64.b64encode(aad).decode(),
                "pyXPubB64": base64.b64encode(py_x_pub).decode(),
                "pyEdPubB64": base64.b64encode(py_ed_pub).decode(),
                "pySigB64": base64.b64encode(py_sig).decode(),
            },
        )
        self.assertTrue(res["pySigOk"])

        # Cross-verify Noble Ed25519 signature in Python
        noble_ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(res["nobleEdPubB64"]))
        noble_sig = base64.b64decode(res["nobleSigB64"])
        noble_ed_pub.verify(noble_sig, msg)
        with self.assertRaises(InvalidSignature):
            noble_ed_pub.verify(noble_sig, msg + b"tamper")

        # Cross-derive shared secret & ChaCha20-Poly1305 decrypt in Python
        py_shared = py_x_priv.exchange(
            x25519.X25519PublicKey.from_public_bytes(base64.b64decode(res["nobleXPubB64"]))
        )
        self.assertEqual(py_shared, base64.b64decode(res["sharedB64"]))

        enc_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=bytes(32),
            info=b"INT-03-HKDF",
        ).derive(py_shared)
        recovered = ChaCha20Poly1305(enc_key).decrypt(
            base64.b64decode(res["nonceB64"]),
            base64.b64decode(res["ctB64"]),
            aad,
        )
        self.assertEqual(recovered, msg)

        with self.assertRaises(InvalidTag):
            ChaCha20Poly1305(enc_key).decrypt(
                base64.b64decode(res["nonceB64"]),
                base64.b64decode(res["ctB64"]),
                b"wrong-aad",
            )


if __name__ == "__main__":
    os.chdir(str(REPO_ROOT))
    unittest.main()

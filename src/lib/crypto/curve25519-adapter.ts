import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import {
  constantTimeEqual,
  CryptoValidationError,
  isAllZero,
} from '@/lib/crypto/encoding';
import type { AeadEncryptedParts } from '@/lib/crypto/p256-adapter';

export interface X25519KeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Sealed Ed25519 keypair binding privateKey and its derived publicKey together
 * to eliminate Double Public Key Signing Function Oracle vectors (arXiv:2308.15009).
 */
export interface Ed25519KeyPair {
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/** Applies mandatory RFC 7748 scalar clamping on a 32-byte X25519 private scalar copy. */
export function clampX25519Scalar(secretKey: Uint8Array): Uint8Array {
  if (secretKey.byteLength !== 32) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'X25519 scalar must be 32 bytes');
  }
  const clamped = new Uint8Array(secretKey);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;
  return clamped;
}

export function generateX25519KeyPair(): X25519KeyPair {
  const rawSecret = x25519.utils.randomSecretKey();
  const privateKey = clampX25519Scalar(rawSecret);
  rawSecret.fill(0);
  const publicKey = x25519.getPublicKey(privateKey);
  return { privateKey, publicKey };
}

export function deriveX25519SharedSecret(
  privateKey: Uint8Array,
  peerPublicKey: Uint8Array,
): Uint8Array {
  if (privateKey.byteLength !== 32 || peerPublicKey.byteLength !== 32) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'X25519 keys must be 32 bytes');
  }
  const clamped = clampX25519Scalar(privateKey);
  try {
    let shared: Uint8Array;
    try {
      shared = x25519.getSharedSecret(clamped, peerPublicKey);
    } catch {
      throw new CryptoValidationError(
        'ERR_LOW_ORDER_POINT',
        'Rejected X25519 low-order or invalid public point',
      );
    }
    if (shared.byteLength !== 32 || isAllZero(shared)) {
      throw new CryptoValidationError(
        'ERR_LOW_ORDER_POINT',
        'Rejected X25519 low-order point producing all-zero shared secret',
      );
    }
    return shared;
  } finally {
    clamped.fill(0);
  }
}

export function generateEd25519KeyPair(seed?: Uint8Array): Ed25519KeyPair {
  const pair = ed25519.keygen(seed);
  return {
    privateKey: pair.secretKey,
    publicKey: pair.publicKey,
  };
}

/**
 * Signs message using only the sealed Ed25519KeyPair, re-verifying public key ownership
 * against the private key rather than trusting any external public key parameter.
 */
export function signWithEd25519KeyPair(
  keyPair: Ed25519KeyPair,
  message: Uint8Array,
): Uint8Array {
  if (keyPair.privateKey.byteLength !== 32 || keyPair.publicKey.byteLength !== 32) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'Malformed Ed25519 key pair');
  }
  const derivedPub = ed25519.getPublicKey(keyPair.privateKey);
  if (!constantTimeEqual(derivedPub, keyPair.publicKey)) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'Ed25519 keypair binding mismatch');
  }
  return ed25519.sign(message, keyPair.privateKey);
}

export function verifyEd25519Signature(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (publicKey.byteLength !== 32 || signature.byteLength !== 64) {
    return false;
  }
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

export function encryptChaCha20Poly1305(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aadBytes: Uint8Array,
): AeadEncryptedParts {
  if (keyBytes.byteLength !== 32) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'ChaCha20-Poly1305 key must be 32 bytes');
  }
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const sealed = chacha20poly1305(keyBytes, iv, aadBytes).encrypt(plaintext);
  return {
    iv,
    ciphertext: sealed.subarray(0, sealed.byteLength - 16),
    authTag: sealed.subarray(sealed.byteLength - 16),
  };
}

export function decryptChaCha20Poly1305(
  keyBytes: Uint8Array,
  parts: AeadEncryptedParts,
  aadBytes: Uint8Array,
): Uint8Array {
  if (keyBytes.byteLength !== 32 || parts.iv.byteLength !== 12 || parts.authTag.byteLength !== 16) {
    throw new CryptoValidationError('ERR_AEAD_AUTH_FAILED', 'Invalid ChaCha20-Poly1305 inputs');
  }
  const combined = new Uint8Array(parts.ciphertext.byteLength + parts.authTag.byteLength);
  combined.set(parts.ciphertext, 0);
  combined.set(parts.authTag, parts.ciphertext.byteLength);
  try {
    return chacha20poly1305(keyBytes, parts.iv, aadBytes).decrypt(combined);
  } catch {
    throw new CryptoValidationError('ERR_AEAD_AUTH_FAILED', 'ChaCha20-Poly1305 authentication tag mismatch');
  }
}

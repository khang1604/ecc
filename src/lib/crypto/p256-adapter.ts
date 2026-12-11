import {
  CryptoValidationError,
  isAllZero,
  toArrayBuffer,
} from '@/lib/crypto/encoding';

// NIST P-256 (secp256r1) domain parameters per FIPS 186-4 / SEC 2
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

export interface P256KeyPairHandle {
  privateKey: CryptoKey;
  publicKeyBytes: Uint8Array;
}

export interface AeadEncryptedParts {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  authTag: Uint8Array;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  return value;
}

function bigIntToFixedBytes(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let cursor = value;
  for (let i = length - 1; i >= 0; i -= 1) {
    out[i] = Number(cursor & 0xffn);
    cursor >>= 8n;
  }
  return out;
}

function modP(value: bigint): bigint {
  const rem = value % P256_P;
  return rem >= 0n ? rem : rem + P256_P;
}

/**
 * Performs NIST SP 800-56A Public Key Validation (PKV) on uncompressed P-256 points
 * before Web Crypto importKey/deriveBits to prevent Invalid Curve Attacks.
 */
export function validateP256PublicKeyBytes(rawPoint: Uint8Array): void {
  if (rawPoint.byteLength !== 65 || rawPoint[0] !== 0x04) {
    throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'Invalid P-256 uncompressed point header');
  }
  const x = bytesToBigInt(rawPoint.subarray(1, 33));
  const y = bytesToBigInt(rawPoint.subarray(33, 65));
  if (x === 0n && y === 0n) {
    throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'Rejected P-256 point at infinity');
  }
  if (x >= P256_P || y >= P256_P) {
    throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'P-256 coordinates out of field range');
  }
  const lhs = modP(y * y);
  const rhs = modP(modP(x * x * x) + modP(P256_A * x) + P256_B);
  if (lhs !== rhs) {
    throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'Point does not lie on NIST P-256 curve');
  }
}

export async function generateP256EcdhKeyPair(
  extractable = false,
): Promise<P256KeyPairHandle> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    extractable,
    ['deriveBits'],
  );
  const raw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', pair.publicKey));
  validateP256PublicKeyBytes(raw);
  return { privateKey: pair.privateKey, publicKeyBytes: raw };
}

export async function generateP256EcdsaKeyPair(
  extractable = false,
): Promise<P256KeyPairHandle> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    extractable,
    ['sign', 'verify'],
  );
  const raw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', pair.publicKey));
  validateP256PublicKeyBytes(raw);
  return { privateKey: pair.privateKey, publicKeyBytes: raw };
}

export async function deriveP256SharedSecret(
  privateKey: CryptoKey,
  peerPublicKeyBytes: Uint8Array,
): Promise<Uint8Array> {
  validateP256PublicKeyBytes(peerPublicKeyBytes);
  const peerKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(peerPublicKeyBytes),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerKey },
    privateKey,
    256,
  );
  const shared = new Uint8Array(bits);
  if (shared.byteLength !== 32 || isAllZero(shared)) {
    throw new CryptoValidationError('ERR_LOW_ORDER_POINT', 'Rejected invalid P-256 shared secret');
  }
  return shared;
}

/** Normalizes ECDSA signature s into low-S half [1, n/2] against malleability. */
export function normalizeEcdsaLowS(sigP1363: Uint8Array): Uint8Array {
  if (sigP1363.byteLength !== 64) {
    throw new CryptoValidationError('ERR_SIGNATURE_VERIFICATION_FAILED', 'Malformed P-256 signature size');
  }
  const r = bytesToBigInt(sigP1363.subarray(0, 32));
  let s = bytesToBigInt(sigP1363.subarray(32, 64));
  if (r <= 0n || r >= P256_N || s <= 0n || s >= P256_N) {
    throw new CryptoValidationError('ERR_SIGNATURE_VERIFICATION_FAILED', 'Signature scalar out of bounds');
  }
  if (s > P256_HALF_N) {
    s = P256_N - s;
  }
  const out = new Uint8Array(64);
  out.set(sigP1363.subarray(0, 32), 0);
  out.set(bigIntToFixedBytes(s, 32), 32);
  return out;
}

export function isEcdsaLowS(sigP1363: Uint8Array): boolean {
  if (sigP1363.byteLength !== 64) {
    return false;
  }
  const r = bytesToBigInt(sigP1363.subarray(0, 32));
  const s = bytesToBigInt(sigP1363.subarray(32, 64));
  return r > 0n && r < P256_N && s > 0n && s <= P256_HALF_N;
}

export async function signP256Message(
  privateKey: CryptoKey,
  message: Uint8Array,
): Promise<Uint8Array> {
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(message),
  );
  return normalizeEcdsaLowS(new Uint8Array(sigBuf));
}

export async function verifyP256Message(
  publicKeyBytes: Uint8Array,
  message: Uint8Array,
  sigP1363: Uint8Array,
): Promise<boolean> {
  validateP256PublicKeyBytes(publicKeyBytes);
  if (!isEcdsaLowS(sigP1363)) {
    return false;
  }
  const pubKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(publicKeyBytes),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  return globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    toArrayBuffer(sigP1363),
    toArrayBuffer(message),
  );
}

export async function encryptAes256Gcm(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aadBytes: Uint8Array,
): Promise<AeadEncryptedParts> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const sealed = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aadBytes), tagLength: 128 },
      aesKey,
      toArrayBuffer(plaintext),
    ),
  );
  return {
    iv,
    ciphertext: sealed.subarray(0, sealed.byteLength - 16),
    authTag: sealed.subarray(sealed.byteLength - 16),
  };
}

export async function decryptAes256Gcm(
  keyBytes: Uint8Array,
  parts: AeadEncryptedParts,
  aadBytes: Uint8Array,
): Promise<Uint8Array> {
  if (parts.iv.byteLength !== 12 || parts.authTag.byteLength !== 16) {
    throw new CryptoValidationError('ERR_AEAD_AUTH_FAILED', 'Invalid AES-GCM nonce or tag size');
  }
  const combined = new Uint8Array(parts.ciphertext.byteLength + parts.authTag.byteLength);
  combined.set(parts.ciphertext, 0);
  combined.set(parts.authTag, parts.ciphertext.byteLength);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  try {
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(parts.iv), additionalData: toArrayBuffer(aadBytes), tagLength: 128 },
      aesKey,
      toArrayBuffer(combined),
    );
    return new Uint8Array(plainBuf);
  } catch {
    throw new CryptoValidationError('ERR_AEAD_AUTH_FAILED', 'AES-256-GCM authentication tag mismatch');
  }
}

import {
  fromBase64,
  toArrayBuffer,
  toBase64,
  utf8Decode,
  utf8Encode,
} from '@/lib/crypto/encoding';
import type { Curve25519LocalKeys, DeviceKeyBundle } from '@/lib/crypto/types';

export interface Curve25519SecretPayload {
  ikSignPrivB64: string;
  ikDhPrivB64: string;
  spkPrivB64: string;
  opkPrivById: Record<number, string>;
}

export interface WrappedCurve25519Payload {
  v: 1;
  ivB64: string;
  ciphertextB64: string;
}

export interface Curve25519PublicMetadata {
  ikSignPubB64: string;
  ikDhPubB64: string;
  spkId: number;
  spkPubB64: string;
  spkSigB64: string;
  nextOpkId: number;
  opkPubById: Record<number, string>;
}

export interface StoredDeviceKeyRecord {
  userId: string;
  username: string;
  keyVersion: number;
  p256: DeviceKeyBundle['p256'];
  curve25519Public: Curve25519PublicMetadata;
  wrappedCurve25519: WrappedCurve25519Payload;
}

function buildWrapAad(userId: string): Uint8Array {
  return utf8Encode(`ECC-KEYSTORE-WRAP-v1:${userId}`);
}

/** Generates a non-extractable AES-256-GCM Master Wrapping Key for IndexedDB Curve25519 secrets. */
export async function generateMasterWrappingKey(): Promise<CryptoKey> {
  return globalThis.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Encrypts Curve25519 private keys with AES-256-GCM and AAD bound to userId before IndexedDB write. */
export async function wrapCurve25519Secrets(
  wrappingKey: CryptoKey,
  userId: string,
  secrets: Curve25519SecretPayload,
): Promise<WrappedCurve25519Payload> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plainBytes = utf8Encode(JSON.stringify(secrets));
  try {
    const sealed = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(buildWrapAad(userId)),
          tagLength: 128,
        },
        wrappingKey,
        toArrayBuffer(plainBytes),
      ),
    );
    return {
      v: 1,
      ivB64: toBase64(iv),
      ciphertextB64: toBase64(sealed),
    };
  } finally {
    plainBytes.fill(0);
  }
}

/** Decrypts and zeroes transient plaintext bytes for wrapped Curve25519 private keys. */
export async function unwrapCurve25519Secrets(
  wrappingKey: CryptoKey,
  userId: string,
  wrapped: WrappedCurve25519Payload,
): Promise<Curve25519SecretPayload> {
  const iv = fromBase64(wrapped.ivB64);
  const ciphertext = fromBase64(wrapped.ciphertextB64);
  const plainBuf = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(buildWrapAad(userId)),
      tagLength: 128,
    },
    wrappingKey,
    toArrayBuffer(ciphertext),
  );
  const plainBytes = new Uint8Array(plainBuf);
  try {
    return JSON.parse(utf8Decode(plainBytes)) as Curve25519SecretPayload;
  } finally {
    plainBytes.fill(0);
  }
}

export function splitCurve25519Keys(keys: Curve25519LocalKeys): {
  curve25519Public: Curve25519PublicMetadata;
  secrets: Curve25519SecretPayload;
} {
  const opkPubById: Record<number, string> = {};
  const opkPrivById: Record<number, string> = {};
  for (const [opkId, entry] of Object.entries(keys.opkPrivateById)) {
    const numericId = Number(opkId);
    opkPubById[numericId] = entry.pubB64;
    opkPrivById[numericId] = entry.privB64;
  }
  return {
    curve25519Public: {
      ikSignPubB64: keys.ikSignPubB64,
      ikDhPubB64: keys.ikDhPubB64,
      spkId: keys.spkId,
      spkPubB64: keys.spkPubB64,
      spkSigB64: keys.spkSigB64,
      nextOpkId: keys.nextOpkId,
      opkPubById,
    },
    secrets: {
      ikSignPrivB64: keys.ikSignPrivB64,
      ikDhPrivB64: keys.ikDhPrivB64,
      spkPrivB64: keys.spkPrivB64,
      opkPrivById,
    },
  };
}

export function rebuildCurve25519Keys(
  pubMeta: Curve25519PublicMetadata,
  secrets: Curve25519SecretPayload,
): Curve25519LocalKeys {
  const opkPrivateById: Curve25519LocalKeys['opkPrivateById'] = {};
  for (const [opkId, pubB64] of Object.entries(pubMeta.opkPubById)) {
    const numericId = Number(opkId);
    const privB64 = secrets.opkPrivById[numericId];
    if (privB64) {
      opkPrivateById[numericId] = { privB64, pubB64 };
    }
  }
  return {
    ikSignPrivB64: secrets.ikSignPrivB64,
    ikSignPubB64: pubMeta.ikSignPubB64,
    ikDhPrivB64: secrets.ikDhPrivB64,
    ikDhPubB64: pubMeta.ikDhPubB64,
    spkId: pubMeta.spkId,
    spkPrivB64: secrets.spkPrivB64,
    spkPubB64: pubMeta.spkPubB64,
    spkSigB64: pubMeta.spkSigB64,
    nextOpkId: pubMeta.nextOpkId,
    opkPrivateById,
  };
}

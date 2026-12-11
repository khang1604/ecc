export type CryptoErrorCode =
  | 'ERR_INVALID_CURVE_POINT'
  | 'ERR_LOW_ORDER_POINT'
  | 'ERR_MITM_PREKEY_SIGNATURE'
  | 'ERR_SIGNATURE_VERIFICATION_FAILED'
  | 'ERR_AEAD_AUTH_FAILED'
  | 'ERR_REPLAY_DETECTED'
  | 'ERR_INVALID_INPUT';

export class CryptoValidationError extends Error {
  public readonly code: CryptoErrorCode;

  public constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = 'CryptoValidationError';
    this.code = code;
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8Encode(text: string): Uint8Array {
  return textEncoder.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  try {
    const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(normalized);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'Malformed base64 encoding');
  }
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'Malformed hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function encodeLengthPrefixedParts(parts: readonly Uint8Array[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  for (const part of parts) {
    const lenBuf = new Uint8Array(4);
    new DataView(lenBuf.buffer).setUint32(0, part.byteLength, false);
    chunks.push(lenBuf, part);
  }
  return concatBytes(...chunks);
}

export interface CanonicalAadInput {
  v: 1;
  suite: string;
  msgId: string;
  senderId: string;
  recipientId: string;
  ephPub: string;
  spkId: number;
  opkId: number | null;
}

/**
 * Serializes envelope header metadata with explicit 4-byte length prefixes
 * so no field boundary ambiguity can occur inside AEAD AAD.
 */
export function buildCanonicalAadBytes(input: CanonicalAadInput): Uint8Array {
  return encodeLengthPrefixedParts([
    utf8Encode('ECC-CHAT-AAD-v1'),
    utf8Encode(String(input.v)),
    utf8Encode(input.suite),
    utf8Encode(input.msgId),
    utf8Encode(input.senderId),
    utf8Encode(input.recipientId),
    utf8Encode(input.ephPub),
    utf8Encode(String(input.spkId)),
    utf8Encode(input.opkId === null ? 'none' : String(input.opkId)),
  ]);
}

export function buildSpkSignatureMessage(
  username: string,
  cipherSuite: string,
  spkId: number,
  spkPubB64: string,
): Uint8Array {
  return encodeLengthPrefixedParts([
    utf8Encode('ECC-CHAT-SPK-v1'),
    utf8Encode(username.toLowerCase()),
    utf8Encode(cipherSuite),
    utf8Encode(String(spkId)),
    utf8Encode(spkPubB64),
  ]);
}

export function buildEnvelopeSignatureInput(
  aadBytes: Uint8Array,
  ivBytes: Uint8Array,
  ciphertextBytes: Uint8Array,
  authTagBytes: Uint8Array,
): Uint8Array {
  return encodeLengthPrefixedParts([
    utf8Encode('ECC-CHAT-ENV-SIG-v1'),
    aadBytes,
    ivBytes,
    ciphertextBytes,
    authTagBytes,
  ]);
}

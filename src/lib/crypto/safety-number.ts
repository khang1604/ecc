import { sha256 } from '@noble/hashes/sha2';
import { verifyEd25519Signature, generateX25519KeyPair } from '@/lib/crypto/curve25519-adapter';
import {
  buildCanonicalAadBytes,
  buildEnvelopeSignatureInput,
  buildSpkSignatureMessage,
  concatBytes,
  fromBase64,
  toBase64,
  utf8Encode,
} from '@/lib/crypto/encoding';
import { generateP256EcdhKeyPair, verifyP256Message } from '@/lib/crypto/p256-adapter';
import type { AttackSimulationResult, PeerPrekeyBundle } from '@/lib/crypto/types';
import type { E2eeEnvelope } from '@/lib/protocol/schemas';

/**
 * Derives a symmetric 60-digit verification code (12 groups of 5 digits)
 * sorted by user ID so both peers obtain the exact same digits.
 */
export function computeSafetyNumber(
  userAId: string,
  ikSignPubAB64: string,
  userBId: string,
  ikSignPubBB64: string,
): string[] {
  const pairA = `${userAId}:${ikSignPubAB64}`;
  const pairB = `${userBId}:${ikSignPubBB64}`;
  const [first, second] = pairA <= pairB ? [pairA, pairB] : [pairB, pairA];

  let acc = sha256(concatBytes(utf8Encode('ECC-SAFETY-NUMBER-v1|'), utf8Encode(first), utf8Encode('|'), utf8Encode(second)));
  for (let round = 0; round < 32; round += 1) {
    acc = sha256(concatBytes(acc, utf8Encode(first), utf8Encode(second)));
  }

  const digits: string[] = [];
  for (let group = 0; group < 12; group += 1) {
    const idx = (group * 2) % 30;
    const num = ((acc[idx] << 8) | acc[idx + 1] | (group << 16)) % 100_000;
    digits.push(String(num).padStart(5, '0'));
    if (group === 5) {
      acc = sha256(acc);
    }
  }
  return digits;
}

/** Generates a deterministic 21x21 QR-style matrix from 12 5-digit groups. */
export function buildSafetyQrMatrix(groups: readonly string[]): boolean[][] {
  const digest = sha256(utf8Encode(groups.join('')));
  const size = 21;
  const grid: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      const inTopLeft = r < 7 && c < 7;
      const inTopRight = r < 7 && c >= 14;
      const inBottomLeft = r >= 14 && c < 7;
      if (inTopLeft || inTopRight || inBottomLeft) {
        const lr = r >= 14 ? r - 14 : r;
        const lc = c >= 14 ? c - 14 : c;
        const border = lr === 0 || lr === 6 || lc === 0 || lc === 6;
        const center = lr >= 2 && lr <= 4 && lc >= 2 && lc <= 4;
        grid[r][c] = border || center;
        continue;
      }
      const sepZone = (r < 8 && c < 8) || (r < 8 && c >= 13) || (r >= 13 && c < 8);
      if (sepZone) {
        grid[r][c] = false;
        continue;
      }
      const byteVal = digest[(r * 7 + c * 3) % digest.length];
      grid[r][c] = ((byteVal >> ((r + c) & 7)) & 1) === 1;
    }
  }
  return grid;
}

/**
 * Simulates a 1-bit ciphertext tamper strictly inside browser memory against Verify-before-Decrypt.
 * Zero network requests or server mutations occur.
 */
export async function simulateCiphertextTamper(
  envelope: E2eeEnvelope,
): Promise<AttackSimulationResult> {
  const start = performance.now();
  const mutatedBytes = new Uint8Array(fromBase64(envelope.ciphertext));
  mutatedBytes[0] ^= 0x01;

  const aadBytes = buildCanonicalAadBytes({
    v: envelope.v,
    suite: envelope.suite,
    msgId: envelope.msgId,
    senderId: envelope.senderId,
    recipientId: envelope.recipientId,
    ephPub: envelope.ephPub,
    spkId: envelope.spkId,
    opkId: envelope.opkId,
  });
  const sigInput = buildEnvelopeSignatureInput(
    aadBytes,
    fromBase64(envelope.iv),
    mutatedBytes,
    fromBase64(envelope.authTag),
  );
  const sigBytes = fromBase64(envelope.sig);
  const pubBytes = fromBase64(envelope.senderIkSignPub);

  const valid =
    envelope.suite === 'ECC-25519-CHACHA-v1'
      ? verifyEd25519Signature(pubBytes, sigInput, sigBytes)
      : await verifyP256Message(pubBytes, sigInput, sigBytes);

  return {
    kind: 'tamper',
    blocked: !valid,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

/**
 * Simulates an active MITM replacing the peer's Signed Prekey while keeping original SPK signature.
 */
export async function simulateMitmKeySwap(
  bundle: Pick<PeerPrekeyBundle, 'username' | 'cipherSuite' | 'ikSignPub' | 'spkId' | 'spkSig'>,
): Promise<AttackSimulationResult> {
  const start = performance.now();
  const fakeSpkPub =
    bundle.cipherSuite === 'ECC-25519-CHACHA-v1'
      ? toBase64(generateX25519KeyPair().publicKey)
      : toBase64((await generateP256EcdhKeyPair(false)).publicKeyBytes);

  const spkMsg = buildSpkSignatureMessage(bundle.username, bundle.cipherSuite, bundle.spkId, fakeSpkPub);
  const sigBytes = fromBase64(bundle.spkSig);
  const ikPubBytes = fromBase64(bundle.ikSignPub);

  const valid =
    bundle.cipherSuite === 'ECC-25519-CHACHA-v1'
      ? verifyEd25519Signature(ikPubBytes, spkMsg, sigBytes)
      : await verifyP256Message(ikPubBytes, spkMsg, sigBytes);

  return {
    kind: 'mitm',
    blocked: !valid,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

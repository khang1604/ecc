import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import {
  decryptChaCha20Poly1305,
  deriveX25519SharedSecret,
  encryptChaCha20Poly1305,
  generateX25519KeyPair,
  signWithEd25519KeyPair,
  verifyEd25519Signature,
} from '@/lib/crypto/curve25519-adapter';
import {
  buildCanonicalAadBytes,
  buildEnvelopeSignatureInput,
  buildSpkSignatureMessage,
  concatBytes,
  CryptoValidationError,
  fromBase64,
  toBase64,
  utf8Decode,
  utf8Encode,
} from '@/lib/crypto/encoding';
import {
  decryptAes256Gcm,
  deriveP256SharedSecret,
  encryptAes256Gcm,
  generateP256EcdhKeyPair,
  signP256Message,
  validateP256PublicKeyBytes,
  verifyP256Message,
} from '@/lib/crypto/p256-adapter';
import type { CryptoTimingMetrics, DeviceKeyBundle, PeerPrekeyBundle } from '@/lib/crypto/types';
import type { CipherSuiteId, E2eeEnvelope } from '@/lib/protocol/schemas';

const HKDF_ZERO_SALT = new Uint8Array(32);

export class ReplayGuard {
  private readonly seen = new Set<string>();
  private readonly maxEntries: number;

  public constructor(maxEntries = 5000) {
    this.maxEntries = maxEntries;
  }

  public assertFresh(msgId: string): void {
    if (this.seen.has(msgId)) {
      throw new CryptoValidationError('ERR_REPLAY_DETECTED', `Duplicate envelope ${msgId}`);
    }
    this.seen.add(msgId);
    if (this.seen.size > this.maxEntries) {
      const oldest = this.seen.values().next().value;
      if (oldest) {
        this.seen.delete(oldest);
      }
    }
  }
}

export async function verifyPeerPrekeyBundle(bundle: PeerPrekeyBundle): Promise<void> {
  const msg = buildSpkSignatureMessage(bundle.username, bundle.cipherSuite, bundle.spkId, bundle.spkPub);
  const ikSignBytes = fromBase64(bundle.ikSignPub);
  const sigBytes = fromBase64(bundle.spkSig);

  if (bundle.cipherSuite === 'ECC-25519-CHACHA-v1') {
    if (!verifyEd25519Signature(ikSignBytes, msg, sigBytes)) {
      throw new CryptoValidationError('ERR_MITM_PREKEY_SIGNATURE', 'Invalid Curve25519 SPK signature');
    }
    if (fromBase64(bundle.ikDhPub).byteLength !== 32 || fromBase64(bundle.spkPub).byteLength !== 32) {
      throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'Invalid X25519 public key length');
    }
    if (bundle.opk && fromBase64(bundle.opk.pubKey).byteLength !== 32) {
      throw new CryptoValidationError('ERR_INVALID_CURVE_POINT', 'Invalid X25519 OPK public key');
    }
    return;
  }

  validateP256PublicKeyBytes(ikSignBytes);
  validateP256PublicKeyBytes(fromBase64(bundle.ikDhPub));
  validateP256PublicKeyBytes(fromBase64(bundle.spkPub));
  if (bundle.opk) {
    validateP256PublicKeyBytes(fromBase64(bundle.opk.pubKey));
  }
  if (!(await verifyP256Message(ikSignBytes, msg, sigBytes))) {
    throw new CryptoValidationError('ERR_MITM_PREKEY_SIGNATURE', 'Invalid NIST P-256 SPK signature');
  }
}

function deriveMessageEncryptionKey(ikm: Uint8Array, suite: CipherSuiteId, msgId: string): Uint8Array {
  try {
    return hkdf(sha256, ikm, HKDF_ZERO_SALT, utf8Encode(`ECC-E2EE-CHAT-MSG-v1|${suite}|${msgId}`), 32);
  } finally {
    ikm.fill(0);
  }
}

async function computeSenderSharedKey(
  senderKeys: DeviceKeyBundle,
  peerBundle: PeerPrekeyBundle,
  msgId: string,
): Promise<{ encKey: Uint8Array; ephPubB64: string; senderIkSignPub: string; senderIkDhPub: string }> {
  if (peerBundle.cipherSuite === 'ECC-25519-CHACHA-v1') {
    const ek = generateX25519KeyPair();
    const dhIk = deriveX25519SharedSecret(
      fromBase64(senderKeys.curve25519.ikDhPrivB64),
      fromBase64(peerBundle.ikDhPub),
    );
    const dhSpk = deriveX25519SharedSecret(ek.privateKey, fromBase64(peerBundle.spkPub));
    const dhOpk = peerBundle.opk
      ? deriveX25519SharedSecret(ek.privateKey, fromBase64(peerBundle.opk.pubKey))
      : new Uint8Array(0);
    ek.privateKey.fill(0);
    const encKey = deriveMessageEncryptionKey(concatBytes(dhIk, dhSpk, dhOpk), peerBundle.cipherSuite, msgId);
    dhIk.fill(0);
    dhSpk.fill(0);
    dhOpk.fill(0);
    return {
      encKey,
      ephPubB64: toBase64(ek.publicKey),
      senderIkSignPub: senderKeys.curve25519.ikSignPubB64,
      senderIkDhPub: senderKeys.curve25519.ikDhPubB64,
    };
  }

  const ek = await generateP256EcdhKeyPair(false);
  const dhIk = await deriveP256SharedSecret(senderKeys.p256.ikDhPrivKey, fromBase64(peerBundle.ikDhPub));
  const dhSpk = await deriveP256SharedSecret(ek.privateKey, fromBase64(peerBundle.spkPub));
  const dhOpk = peerBundle.opk
    ? await deriveP256SharedSecret(ek.privateKey, fromBase64(peerBundle.opk.pubKey))
    : new Uint8Array(0);
  const encKey = deriveMessageEncryptionKey(concatBytes(dhIk, dhSpk, dhOpk), peerBundle.cipherSuite, msgId);
  dhIk.fill(0);
  dhSpk.fill(0);
  dhOpk.fill(0);
  return {
    encKey,
    ephPubB64: toBase64(ek.publicKeyBytes),
    senderIkSignPub: senderKeys.p256.ikSignPubB64,
    senderIkDhPub: senderKeys.p256.ikDhPubB64,
  };
}

async function computeRecipientSharedKey(
  recipientKeys: DeviceKeyBundle,
  envelope: E2eeEnvelope,
): Promise<Uint8Array> {
  const ephBytes = fromBase64(envelope.ephPub);
  const senderDhPub = fromBase64(envelope.senderIkDhPub);

  if (envelope.suite === 'ECC-25519-CHACHA-v1') {
    const dhIk = deriveX25519SharedSecret(fromBase64(recipientKeys.curve25519.ikDhPrivB64), senderDhPub);
    const dhSpk = deriveX25519SharedSecret(fromBase64(recipientKeys.curve25519.spkPrivB64), ephBytes);
    let dhOpk: Uint8Array = new Uint8Array(0);
    if (envelope.opkId !== null) {
      const opk = recipientKeys.curve25519.opkPrivateById[envelope.opkId];
      if (!opk) {
        throw new CryptoValidationError('ERR_INVALID_INPUT', 'Missing Curve25519 one-time prekey');
      }
      dhOpk = deriveX25519SharedSecret(fromBase64(opk.privB64), ephBytes);
    }
    const encKey = deriveMessageEncryptionKey(concatBytes(dhIk, dhSpk, dhOpk), envelope.suite, envelope.msgId);
    dhIk.fill(0);
    dhSpk.fill(0);
    dhOpk.fill(0);
    return encKey;
  }

  const dhIk = await deriveP256SharedSecret(recipientKeys.p256.ikDhPrivKey, senderDhPub);
  const dhSpk = await deriveP256SharedSecret(recipientKeys.p256.spkPrivKey, ephBytes);
  let dhOpk: Uint8Array = new Uint8Array(0);
  if (envelope.opkId !== null) {
    const opk = recipientKeys.p256.opkPrivateById[envelope.opkId];
    if (!opk) {
      throw new CryptoValidationError('ERR_INVALID_INPUT', 'Missing NIST P-256 one-time prekey');
    }
    dhOpk = await deriveP256SharedSecret(opk.privKey, ephBytes);
  }
  const encKey = deriveMessageEncryptionKey(concatBytes(dhIk, dhSpk, dhOpk), envelope.suite, envelope.msgId);
  dhIk.fill(0);
  dhSpk.fill(0);
  dhOpk.fill(0);
  return encKey;
}

export async function encryptMessageEnvelope(params: {
  senderKeys: DeviceKeyBundle;
  peerBundle: PeerPrekeyBundle;
  plaintext: string;
}): Promise<{ envelope: E2eeEnvelope; metrics: CryptoTimingMetrics }> {
  const tStart = performance.now();
  await verifyPeerPrekeyBundle(params.peerBundle);

  const msgId = globalThis.crypto.randomUUID();
  const suite = params.peerBundle.cipherSuite;

  const tDh0 = performance.now();
  const derived = await computeSenderSharedKey(params.senderKeys, params.peerBundle, msgId);
  const ecdhMs = performance.now() - tDh0;

  const aadBytes = buildCanonicalAadBytes({
    v: 1,
    suite,
    msgId,
    senderId: params.senderKeys.userId,
    recipientId: params.peerBundle.userId,
    ephPub: derived.ephPubB64,
    spkId: params.peerBundle.spkId,
    opkId: params.peerBundle.opk ? params.peerBundle.opk.opkId : null,
  });

  const tAead0 = performance.now();
  const plainBytes = utf8Encode(params.plaintext);
  const aead =
    suite === 'ECC-25519-CHACHA-v1'
      ? encryptChaCha20Poly1305(derived.encKey, plainBytes, aadBytes)
      : await encryptAes256Gcm(derived.encKey, plainBytes, aadBytes);
  derived.encKey.fill(0);
  const aeadMs = performance.now() - tAead0;

  const tSig0 = performance.now();
  const sigInput = buildEnvelopeSignatureInput(aadBytes, aead.iv, aead.ciphertext, aead.authTag);
  const sigBytes =
    suite === 'ECC-25519-CHACHA-v1'
      ? signWithEd25519KeyPair(
          {
            privateKey: fromBase64(params.senderKeys.curve25519.ikSignPrivB64),
            publicKey: fromBase64(params.senderKeys.curve25519.ikSignPubB64),
          },
          sigInput,
        )
      : await signP256Message(params.senderKeys.p256.ikSignPrivKey, sigInput);
  const signatureMs = performance.now() - tSig0;

  return {
    envelope: {
      v: 1,
      suite,
      msgId,
      senderId: params.senderKeys.userId,
      recipientId: params.peerBundle.userId,
      senderIkSignPub: derived.senderIkSignPub,
      senderIkDhPub: derived.senderIkDhPub,
      ephPub: derived.ephPubB64,
      spkId: params.peerBundle.spkId,
      opkId: params.peerBundle.opk ? params.peerBundle.opk.opkId : null,
      iv: toBase64(aead.iv),
      ciphertext: toBase64(aead.ciphertext),
      authTag: toBase64(aead.authTag),
      sig: toBase64(sigBytes),
      sentAt: new Date().toISOString(),
    },
    metrics: {
      ecdhMs: Number(ecdhMs.toFixed(3)),
      aeadMs: Number(aeadMs.toFixed(3)),
      signatureMs: Number(signatureMs.toFixed(3)),
      totalMs: Number((performance.now() - tStart).toFixed(3)),
    },
  };
}

export async function decryptMessageEnvelope(params: {
  envelope: E2eeEnvelope;
  recipientKeys: DeviceKeyBundle;
  replayGuard?: ReplayGuard;
  pinnedPeerIkSignPub?: string;
}): Promise<{ plaintext: string; consumedOpkId: number | null; metrics: CryptoTimingMetrics }> {
  const tStart = performance.now();
  const { envelope, recipientKeys } = params;

  if (envelope.recipientId !== recipientKeys.userId) {
    throw new CryptoValidationError('ERR_INVALID_INPUT', 'Envelope recipient mismatch');
  }
  if (params.pinnedPeerIkSignPub && envelope.senderIkSignPub !== params.pinnedPeerIkSignPub) {
    throw new CryptoValidationError('ERR_MITM_PREKEY_SIGNATURE', 'Sender identity key mismatch');
  }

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
  const ivBytes = fromBase64(envelope.iv);
  const cipherBytes = fromBase64(envelope.ciphertext);
  const tagBytes = fromBase64(envelope.authTag);
  const sigInput = buildEnvelopeSignatureInput(aadBytes, ivBytes, cipherBytes, tagBytes);

  const tSig0 = performance.now();
  const sigValid =
    envelope.suite === 'ECC-25519-CHACHA-v1'
      ? verifyEd25519Signature(fromBase64(envelope.senderIkSignPub), sigInput, fromBase64(envelope.sig))
      : await verifyP256Message(fromBase64(envelope.senderIkSignPub), sigInput, fromBase64(envelope.sig));
  if (!sigValid) {
    throw new CryptoValidationError('ERR_SIGNATURE_VERIFICATION_FAILED', 'Verify-before-Decrypt rejected envelope');
  }
  const signatureMs = performance.now() - tSig0;
  params.replayGuard?.assertFresh(envelope.msgId);

  const tDh0 = performance.now();
  const encKey = await computeRecipientSharedKey(recipientKeys, envelope);
  const ecdhMs = performance.now() - tDh0;

  const tAead0 = performance.now();
  const plainBytes =
    envelope.suite === 'ECC-25519-CHACHA-v1'
      ? decryptChaCha20Poly1305(encKey, { iv: ivBytes, ciphertext: cipherBytes, authTag: tagBytes }, aadBytes)
      : await decryptAes256Gcm(encKey, { iv: ivBytes, ciphertext: cipherBytes, authTag: tagBytes }, aadBytes);
  encKey.fill(0);
  const aeadMs = performance.now() - tAead0;

  return {
    plaintext: utf8Decode(plainBytes),
    consumedOpkId: envelope.opkId,
    metrics: {
      ecdhMs: Number(ecdhMs.toFixed(3)),
      aeadMs: Number(aeadMs.toFixed(3)),
      signatureMs: Number(signatureMs.toFixed(3)),
      totalMs: Number((performance.now() - tStart).toFixed(3)),
    },
  };
}

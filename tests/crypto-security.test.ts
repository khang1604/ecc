import { describe, expect, it } from 'vitest';
import {
  clampX25519Scalar,
  decryptChaCha20Poly1305,
  deriveX25519SharedSecret,
  generateEd25519KeyPair,
  signWithEd25519KeyPair,
  verifyEd25519Signature,
} from '@/lib/crypto/curve25519-adapter';
import {
  buildCanonicalAadBytes,
  CryptoValidationError,
  fromBase64,
  fromHex,
  toBase64,
  toHex,
  utf8Encode,
} from '@/lib/crypto/encoding';
import { generateDualSuiteRegistrationBundles } from '@/lib/crypto/keygen';
import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  validateP256PublicKeyBytes,
} from '@/lib/crypto/p256-adapter';
import {
  decryptMessageEnvelope,
  encryptMessageEnvelope,
  ReplayGuard,
  verifyPeerPrekeyBundle,
} from '@/lib/crypto/protocol';
import {
  generateMasterWrappingKey,
  unwrapCurve25519Secrets,
  wrapCurve25519Secrets,
} from '@/lib/crypto/keystore';
import type { DeviceKeyBundle, PeerPrekeyBundle } from '@/lib/crypto/types';
import type { CipherSuiteId } from '@/lib/protocol/schemas';

async function createTestActors() {
  const aliceGen = await generateDualSuiteRegistrationBundles('alice', 5, false);
  const bobGen = await generateDualSuiteRegistrationBundles('bob', 5, false);

  const alice: DeviceKeyBundle = {
    userId: '11111111-1111-4111-8111-111111111111',
    username: 'alice',
    keyVersion: 1,
    curve25519: aliceGen.curve25519,
    p256: aliceGen.p256,
  };
  const bob: DeviceKeyBundle = {
    userId: '22222222-2222-4222-8222-222222222222',
    username: 'bob',
    keyVersion: 1,
    curve25519: bobGen.curve25519,
    p256: bobGen.p256,
  };

  function getPeerBundle(suite: CipherSuiteId, withOpk: boolean): PeerPrekeyBundle {
    if (suite === 'ECC-25519-CHACHA-v1') {
      return {
        userId: bob.userId,
        username: 'bob',
        cipherSuite: suite,
        keyVersion: 1,
        ikSignPub: bob.curve25519.ikSignPubB64,
        ikDhPub: bob.curve25519.ikDhPubB64,
        spkId: bob.curve25519.spkId,
        spkPub: bob.curve25519.spkPubB64,
        spkSig: bob.curve25519.spkSigB64,
        opk: withOpk ? { opkId: 1, pubKey: bob.curve25519.opkPrivateById[1].pubB64 } : null,
      };
    }
    return {
      userId: bob.userId,
      username: 'bob',
      cipherSuite: suite,
      keyVersion: 1,
      ikSignPub: bob.p256.ikSignPubB64,
      ikDhPub: bob.p256.ikDhPubB64,
      spkId: bob.p256.spkId,
      spkPub: bob.p256.spkPubB64,
      spkSig: bob.p256.spkSigB64,
      opk: withOpk ? { opkId: 1, pubKey: bob.p256.opkPrivateById[1].pubB64 } : null,
    };
  }

  return { alice, bob, getPeerBundle };
}

describe('ECC E2EE Protocol Security & Correctness Suite', () => {
  it.each<[CipherSuiteId, boolean]>([
    ['ECC-25519-CHACHA-v1', true],
    ['ECC-25519-CHACHA-v1', false],
    ['ECC-P256-AESGCM-v1', true],
    ['ECC-P256-AESGCM-v1', false],
  ])('SEC-01 roundtrip & non-deterministic ciphertext (%s, opk=%s)', async (suite, withOpk) => {
    const { alice, bob, getPeerBundle } = await createTestActors();
    const secret = 'SECRET_MARKER_01_VIETNAMESE_Tieng_Viet';

    const first = await encryptMessageEnvelope({
      senderKeys: alice,
      peerBundle: getPeerBundle(suite, withOpk),
      plaintext: secret,
    });
    const second = await encryptMessageEnvelope({
      senderKeys: alice,
      peerBundle: getPeerBundle(suite, withOpk),
      plaintext: secret,
    });

    expect(JSON.stringify(first.envelope)).not.toContain(secret);
    expect(first.envelope.iv).not.toEqual(second.envelope.iv);
    expect(first.envelope.ciphertext).not.toEqual(second.envelope.ciphertext);
    expect(first.metrics.totalMs).toBeGreaterThanOrEqual(0);

    const decrypted = await decryptMessageEnvelope({
      envelope: first.envelope,
      recipientKeys: bob,
      pinnedPeerIkSignPub:
        suite === 'ECC-25519-CHACHA-v1'
          ? alice.curve25519.ikSignPubB64
          : alice.p256.ikSignPubB64,
    });
    expect(decrypted.plaintext).toBe(secret);
    expect(decrypted.consumedOpkId).toBe(withOpk ? 1 : null);
  });

  it('SEC-02 detects 1-bit tamper on ciphertext, iv, authTag, and AAD metadata', async () => {
    const { alice, bob, getPeerBundle } = await createTestActors();
    const { envelope } = await encryptMessageEnvelope({
      senderKeys: alice,
      peerBundle: getPeerBundle('ECC-25519-CHACHA-v1', true),
      plaintext: 'Tamper defense check',
    });

    const flippedCipher = new Uint8Array(fromBase64(envelope.ciphertext));
    flippedCipher[0] ^= 0x01;
    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, ciphertext: toBase64(flippedCipher) },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    const flippedIv = new Uint8Array(fromBase64(envelope.iv));
    flippedIv[0] ^= 0x01;
    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, iv: toBase64(flippedIv) },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    const flippedTag = new Uint8Array(fromBase64(envelope.authTag));
    flippedTag[0] ^= 0x01;
    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, authTag: toBase64(flippedTag) },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    const spoofedMsgId = '99999999-9999-4999-8999-999999999999';
    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, msgId: spoofedMsgId },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    // Independent AEAD tag verification if signature layer were bypassed
    const key = new Uint8Array(32).fill(7);
    const aad1 = buildCanonicalAadBytes({
      v: 1,
      suite: 'ECC-P256-AESGCM-v1',
      msgId: envelope.msgId,
      senderId: alice.userId,
      recipientId: bob.userId,
      ephPub: envelope.ephPub,
      spkId: 1,
      opkId: null,
    });
    const aad2 = buildCanonicalAadBytes({
      v: 1,
      suite: 'ECC-P256-AESGCM-v1',
      msgId: spoofedMsgId,
      senderId: alice.userId,
      recipientId: bob.userId,
      ephPub: envelope.ephPub,
      spkId: 1,
      opkId: null,
    });
    const sealed = await encryptAes256Gcm(key, utf8Encode('aead check'), aad1);
    await expect(decryptAes256Gcm(key, sealed, aad2)).rejects.toMatchObject({
      code: 'ERR_AEAD_AUTH_FAILED',
    });

    const chaKey = new Uint8Array(32).fill(9);
    expect(() =>
      decryptChaCha20Poly1305(
        chaKey,
        { iv: new Uint8Array(12), ciphertext: new Uint8Array([1, 2]), authTag: new Uint8Array(16) },
        aad1,
      ),
    ).toThrow(CryptoValidationError);
  });

  it('SEC-03 rejects MITM PrekeyBundle SPK substitution', async () => {
    const { getPeerBundle } = await createTestActors();
    const attackerGen = await generateDualSuiteRegistrationBundles('mallory', 1, false);
    const bobP256 = getPeerBundle('ECC-P256-AESGCM-v1', true);
    const tamperedBundle: PeerPrekeyBundle = {
      ...bobP256,
      spkPub: attackerGen.p256.spkPubB64,
    };

    await expect(verifyPeerPrekeyBundle(tamperedBundle)).rejects.toMatchObject({
      code: 'ERR_MITM_PREKEY_SIGNATURE',
    });
  });

  it('SEC-04 rejects Invalid Curve points on P-256 and X25519 low-order points', () => {
    const fakePoint = new Uint8Array(65);
    fakePoint[0] = 0x04;
    fakePoint[1] = 0x01;
    fakePoint[33] = 0x02;
    expect(() => validateP256PublicKeyBytes(fakePoint)).toThrowError(CryptoValidationError);

    const lowOrderAllZero = new Uint8Array(32);
    const priv = new Uint8Array(32).fill(5);
    expect(() => deriveX25519SharedSecret(priv, lowOrderAllZero)).toThrowError(CryptoValidationError);
  });

  it('SEC-05 rejects replayed message IDs via ReplayGuard', async () => {
    const { alice, bob, getPeerBundle } = await createTestActors();
    const guard = new ReplayGuard();
    const { envelope } = await encryptMessageEnvelope({
      senderKeys: alice,
      peerBundle: getPeerBundle('ECC-25519-CHACHA-v1', false),
      plaintext: 'Single delivery only',
    });

    await expect(
      decryptMessageEnvelope({ envelope, recipientKeys: bob, replayGuard: guard }),
    ).resolves.toMatchObject({ plaintext: 'Single delivery only' });

    await expect(
      decryptMessageEnvelope({ envelope, recipientKeys: bob, replayGuard: guard }),
    ).rejects.toMatchObject({ code: 'ERR_REPLAY_DETECTED' });
  });

  it('SEC-07 enforces RFC 7748 clamping/vector and sealed Ed25519 KeyPair binding', () => {
    // Official RFC 7748 §6.1 Alice/Bob X25519 test vector
    const alicePriv = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bobPub = fromHex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const expectedShared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';

    const clamped = clampX25519Scalar(new Uint8Array(32).fill(0xff));
    expect(clamped[0] & 0b0000_0111).toBe(0);
    expect(clamped[31] & 0b1100_0000).toBe(0b0100_0000);

    const shared = deriveX25519SharedSecret(alicePriv, bobPub);
    expect(toHex(shared)).toBe(expectedShared);

    const kp = generateEd25519KeyPair();
    const other = generateEd25519KeyPair();
    const msg = utf8Encode('Sealed Ed25519 sign input');
    const sig = signWithEd25519KeyPair(kp, msg);
    expect(verifyEd25519Signature(kp.publicKey, msg, sig)).toBe(true);
    expect(verifyEd25519Signature(other.publicKey, msg, sig)).toBe(false);
    expect(() =>
      signWithEd25519KeyPair({ privateKey: kp.privateKey, publicKey: other.publicKey }, msg),
    ).toThrow(CryptoValidationError);
  });

  it('SEC-02 detects 1-bit ciphertext and AAD tamper on NIST P-256 (ECDSA + AES-256-GCM)', async () => {
    const { alice, bob, getPeerBundle } = await createTestActors();
    const { envelope } = await encryptMessageEnvelope({
      senderKeys: alice,
      peerBundle: getPeerBundle('ECC-P256-AESGCM-v1', true),
      plaintext: 'P-256 tamper verification',
    });

    const flippedCipher = new Uint8Array(fromBase64(envelope.ciphertext));
    flippedCipher[0] ^= 0x01;
    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, ciphertext: toBase64(flippedCipher) },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, msgId: '88888888-8888-4888-8888-888888888888' },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_SIGNATURE_VERIFICATION_FAILED' });

    await expect(
      decryptMessageEnvelope({
        envelope: { ...envelope, recipientId: alice.userId },
        recipientKeys: bob,
      }),
    ).rejects.toMatchObject({ code: 'ERR_INVALID_INPUT' });
  });

  it('Master Wrapping Key protects Curve25519 secrets with non-extractable AES-256-GCM and AAD binding', async () => {
    const masterKey = await generateMasterWrappingKey();
    expect(masterKey.extractable).toBe(false);
    await expect(globalThis.crypto.subtle.exportKey('raw', masterKey)).rejects.toThrow();

    const secrets = {
      ikSignPrivB64: 'SECRET_IK_SIGN_PRIV_BASE64_TEST',
      ikDhPrivB64: 'SECRET_IK_DH_PRIV_BASE64_TEST',
      spkPrivB64: 'SECRET_SPK_PRIV_BASE64_TEST',
      opkPrivById: { 1: 'SECRET_OPK_1_PRIV_BASE64_TEST' },
    };
    const wrapped = await wrapCurve25519Secrets(masterKey, 'user-alice-1', secrets);
    const serialized = JSON.stringify(wrapped);
    expect(serialized).not.toContain(secrets.ikSignPrivB64);
    expect(serialized).not.toContain(secrets.ikDhPrivB64);
    expect(serialized).not.toContain(secrets.spkPrivB64);
    expect(serialized).not.toContain(secrets.opkPrivById[1]);

    const unwrapped = await unwrapCurve25519Secrets(masterKey, 'user-alice-1', wrapped);
    expect(unwrapped).toEqual(secrets);

    await expect(
      unwrapCurve25519Secrets(masterKey, 'user-bob-2', wrapped),
    ).rejects.toThrow();

    const tamperedBytes = new Uint8Array(fromBase64(wrapped.ciphertextB64));
    tamperedBytes[0] ^= 0x01;
    await expect(
      unwrapCurve25519Secrets(masterKey, 'user-alice-1', {
        ...wrapped,
        ciphertextB64: toBase64(tamperedBytes),
      }),
    ).rejects.toThrow();
  });
});

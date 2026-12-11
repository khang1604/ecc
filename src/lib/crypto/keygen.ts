import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  signWithEd25519KeyPair,
} from '@/lib/crypto/curve25519-adapter';
import { buildSpkSignatureMessage, toBase64 } from '@/lib/crypto/encoding';
import {
  generateP256EcdhKeyPair,
  generateP256EcdsaKeyPair,
  signP256Message,
} from '@/lib/crypto/p256-adapter';
import type { Curve25519LocalKeys, P256LocalKeys } from '@/lib/crypto/types';
import type { SuiteKeyBundleUpload } from '@/lib/protocol/schemas';

function generateCurve25519SuiteBundle(
  normalizedUser: string,
  opkCount: number,
): { local: Curve25519LocalKeys; upload: SuiteKeyBundleUpload } {
  const ikSign = generateEd25519KeyPair();
  const ikDh = generateX25519KeyPair();
  const spk = generateX25519KeyPair();
  const spkPubB64 = toBase64(spk.publicKey);
  const spkSigB64 = toBase64(
    signWithEd25519KeyPair(
      ikSign,
      buildSpkSignatureMessage(normalizedUser, 'ECC-25519-CHACHA-v1', 1, spkPubB64),
    ),
  );

  const opkPrivateById: Curve25519LocalKeys['opkPrivateById'] = {};
  const oneTimePrekeys: SuiteKeyBundleUpload['oneTimePrekeys'] = [];
  for (let i = 1; i <= opkCount; i += 1) {
    const pair = generateX25519KeyPair();
    const pubB64 = toBase64(pair.publicKey);
    opkPrivateById[i] = { privB64: toBase64(pair.privateKey), pubB64 };
    oneTimePrekeys.push({ opkId: i, pubKey: pubB64 });
  }

  const local: Curve25519LocalKeys = {
    ikSignPrivB64: toBase64(ikSign.privateKey),
    ikSignPubB64: toBase64(ikSign.publicKey),
    ikDhPrivB64: toBase64(ikDh.privateKey),
    ikDhPubB64: toBase64(ikDh.publicKey),
    spkId: 1,
    spkPrivB64: toBase64(spk.privateKey),
    spkPubB64,
    spkSigB64,
    nextOpkId: opkCount + 1,
    opkPrivateById,
  };

  return {
    local,
    upload: {
      cipherSuite: 'ECC-25519-CHACHA-v1',
      ikSignPub: local.ikSignPubB64,
      ikDhPub: local.ikDhPubB64,
      spkId: 1,
      spkPub: local.spkPubB64,
      spkSig: local.spkSigB64,
      oneTimePrekeys,
    },
  };
}

async function generateP256SuiteBundle(
  normalizedUser: string,
  opkCount: number,
  extractableP256: boolean,
): Promise<{ local: P256LocalKeys; upload: SuiteKeyBundleUpload }> {
  const ikSign = await generateP256EcdsaKeyPair(extractableP256);
  const ikDh = await generateP256EcdhKeyPair(extractableP256);
  const spk = await generateP256EcdhKeyPair(extractableP256);
  const spkPubB64 = toBase64(spk.publicKeyBytes);
  const spkSigB64 = toBase64(
    await signP256Message(
      ikSign.privateKey,
      buildSpkSignatureMessage(normalizedUser, 'ECC-P256-AESGCM-v1', 1, spkPubB64),
    ),
  );

  const opkPrivateById: P256LocalKeys['opkPrivateById'] = {};
  const oneTimePrekeys: SuiteKeyBundleUpload['oneTimePrekeys'] = [];
  for (let i = 1; i <= opkCount; i += 1) {
    const pair = await generateP256EcdhKeyPair(extractableP256);
    const pubB64 = toBase64(pair.publicKeyBytes);
    opkPrivateById[i] = { privKey: pair.privateKey, pubB64 };
    oneTimePrekeys.push({ opkId: i, pubKey: pubB64 });
  }

  const local: P256LocalKeys = {
    ikSignPrivKey: ikSign.privateKey,
    ikSignPubB64: toBase64(ikSign.publicKeyBytes),
    ikDhPrivKey: ikDh.privateKey,
    ikDhPubB64: toBase64(ikDh.publicKeyBytes),
    spkId: 1,
    spkPrivKey: spk.privateKey,
    spkPubB64,
    spkSigB64,
    nextOpkId: opkCount + 1,
    opkPrivateById,
  };

  return {
    local,
    upload: {
      cipherSuite: 'ECC-P256-AESGCM-v1',
      ikSignPub: local.ikSignPubB64,
      ikDhPub: local.ikDhPubB64,
      spkId: 1,
      spkPub: local.spkPubB64,
      spkSig: local.spkSigB64,
      oneTimePrekeys,
    },
  };
}

/**
 * Generates separated Curve25519 and NIST P-256 identity, signed prekey, and one-time prekey sets.
 */
export async function generateDualSuiteRegistrationBundles(
  username: string,
  opkCount = 25,
  extractableP256 = false,
): Promise<{
  uploadBundles: SuiteKeyBundleUpload[];
  curve25519: Curve25519LocalKeys;
  p256: P256LocalKeys;
  keygenMs: number;
}> {
  const t0 = performance.now();
  const normalizedUser = username.trim().toLowerCase();
  const suite25519 = generateCurve25519SuiteBundle(normalizedUser, opkCount);
  const suiteP256 = await generateP256SuiteBundle(normalizedUser, opkCount, extractableP256);

  return {
    uploadBundles: [suite25519.upload, suiteP256.upload],
    curve25519: suite25519.local,
    p256: suiteP256.local,
    keygenMs: Number((performance.now() - t0).toFixed(3)),
  };
}

export async function generatePrekeyRefillBatch(
  startOpkId: number,
  count: number,
  suite: 'ECC-25519-CHACHA-v1' | 'ECC-P256-AESGCM-v1',
): Promise<{
  uploadItems: SuiteKeyBundleUpload['oneTimePrekeys'];
  curve25519Entries?: Curve25519LocalKeys['opkPrivateById'];
  p256Entries?: P256LocalKeys['opkPrivateById'];
}> {
  const uploadItems: SuiteKeyBundleUpload['oneTimePrekeys'] = [];
  if (suite === 'ECC-25519-CHACHA-v1') {
    const entries: Curve25519LocalKeys['opkPrivateById'] = {};
    for (let i = 0; i < count; i += 1) {
      const opkId = startOpkId + i;
      const pair = generateX25519KeyPair();
      const pubB64 = toBase64(pair.publicKey);
      entries[opkId] = { privB64: toBase64(pair.privateKey), pubB64 };
      uploadItems.push({ opkId, pubKey: pubB64 });
    }
    return { uploadItems, curve25519Entries: entries };
  }

  const entries: P256LocalKeys['opkPrivateById'] = {};
  for (let i = 0; i < count; i += 1) {
    const opkId = startOpkId + i;
    const pair = await generateP256EcdhKeyPair(false);
    const pubB64 = toBase64(pair.publicKeyBytes);
    entries[opkId] = { privKey: pair.privateKey, pubB64 };
    uploadItems.push({ opkId, pubKey: pubB64 });
  }
  return { uploadItems, p256Entries: entries };
}

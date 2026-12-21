import type { CipherSuiteId, WireMessageEnvelope, WireSuiteId } from '@/lib/protocol/schemas';

export interface CryptoTimingMetrics {
  ecdhMs: number;
  aeadMs: number;
  signatureMs: number;
  totalMs: number;
}

export interface Curve25519LocalKeys {
  ikSignPrivB64: string;
  ikSignPubB64: string;
  ikDhPrivB64: string;
  ikDhPubB64: string;
  spkId: number;
  spkPrivB64: string;
  spkPubB64: string;
  spkSigB64: string;
  nextOpkId: number;
  opkPrivateById: Record<number, { privB64: string; pubB64: string }>;
}

export interface P256LocalKeys {
  ikSignPrivKey: CryptoKey;
  ikSignPubB64: string;
  ikDhPrivKey: CryptoKey;
  ikDhPubB64: string;
  spkId: number;
  spkPrivKey: CryptoKey;
  spkPubB64: string;
  spkSigB64: string;
  nextOpkId: number;
  opkPrivateById: Record<number, { privKey: CryptoKey; pubB64: string }>;
}

export interface DeviceKeyBundle {
  userId: string;
  username: string;
  keyVersion: number;
  curve25519: Curve25519LocalKeys;
  p256: P256LocalKeys;
}

export interface PeerPrekeyBundle {
  userId: string;
  username: string;
  cipherSuite: CipherSuiteId;
  keyVersion: number;
  ikSignPub: string;
  ikDhPub: string;
  spkId: number;
  spkPub: string;
  spkSig: string;
  opk: { opkId: number; pubKey: string } | null;
}

export interface DecryptedMessageItem {
  msgId: string;
  seq: number;
  peerId: string;
  mine: boolean;
  suite: WireSuiteId;
  text: string;
  sentAt: string;
  status: 'SENT' | 'DELIVERED';
  metrics: CryptoTimingMetrics;
  envelope: WireMessageEnvelope;
}

export interface TelemetryRecord {
  timestamp: string;
  msgId: string;
  direction: 'send' | 'receive';
  suite: CipherSuiteId;
  curveLabel: 'Curve25519' | 'NIST P-256';
  plaintextBytes: number;
  ciphertextBytes: number;
  ecdhMs: number;
  aeadMs: number;
  signatureMs: number;
  totalMs: number;
}

export interface AttackSimulationResult {
  kind: 'tamper' | 'mitm';
  blocked: boolean;
  elapsedMs: number;
}

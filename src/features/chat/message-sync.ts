import {
  apiAckMessages,
  apiUploadPrekeys,
  type DirectoryUser,
  type ServerMessageRecord,
} from '@/features/chat/api-client';
import { getCurveDisplayLabel } from '@/features/shared/helpers';
import { CryptoValidationError } from '@/lib/crypto/encoding';
import { generatePrekeyRefillBatch } from '@/lib/crypto/keygen';
import {
  appendTelemetryRecord,
  deleteConsumedOpkLocal,
  getPinnedPeerIdentity,
  saveDeviceKeys,
  savePinnedPeerIdentity,
} from '@/lib/crypto/keystore';
import { decryptMessageEnvelope, ReplayGuard } from '@/lib/crypto/protocol';
import type { DecryptedMessageItem, DeviceKeyBundle, TelemetryRecord } from '@/lib/crypto/types';
import { isPlaintextDemoEnvelope, type CipherSuiteId } from '@/lib/protocol/schemas';

export async function detectDirectoryKeyChanges(
  ownerId: string,
  dirUsers: DirectoryUser[],
): Promise<Record<string, boolean>> {
  const flagged: Record<string, boolean> = {};
  for (const peer of dirUsers) {
    const pinned = await getPinnedPeerIdentity(ownerId, peer.id);
    if (!pinned) {
      await savePinnedPeerIdentity({
        ownerUserId: ownerId,
        peerId: peer.id,
        ik25519SignPub: peer.ik25519SignPub,
        ikP256SignPub: peer.ikP256SignPub,
        keyVersion: peer.keyVersion,
        updatedAt: new Date().toISOString(),
      });
      continue;
    }
    if (
      pinned.keyVersion !== peer.keyVersion ||
      pinned.ik25519SignPub !== peer.ik25519SignPub ||
      pinned.ikP256SignPub !== peer.ikP256SignPub
    ) {
      flagged[peer.id] = true;
    }
  }
  return flagged;
}

export async function refillLowOpks(
  keys: DeviceKeyBundle,
  opkCounts: Record<CipherSuiteId, number>,
): Promise<void> {
  for (const suite of ['ECC-25519-CHACHA-v1', 'ECC-P256-AESGCM-v1'] as const) {
    if ((opkCounts[suite] ?? 0) >= 5) {
      continue;
    }
    const startId =
      suite === 'ECC-25519-CHACHA-v1' ? keys.curve25519.nextOpkId : keys.p256.nextOpkId;
    const batch = await generatePrekeyRefillBatch(startId, 20, suite);
    const res = await apiUploadPrekeys(suite, batch.uploadItems);
    if (!res.ok) {
      continue;
    }
    if (suite === 'ECC-25519-CHACHA-v1' && batch.curve25519Entries) {
      Object.assign(keys.curve25519.opkPrivateById, batch.curve25519Entries);
      keys.curve25519.nextOpkId = startId + 20;
    } else if (suite === 'ECC-P256-AESGCM-v1' && batch.p256Entries) {
      Object.assign(keys.p256.opkPrivateById, batch.p256Entries);
      keys.p256.nextOpkId = startId + 20;
    }
    await saveDeviceKeys(keys);
  }
}

export async function decryptServerBatch(params: {
  records: ServerMessageRecord[];
  keys: DeviceKeyBundle;
  replayGuard: ReplayGuard;
  activePeerId: string | null;
}): Promise<{
  maxSeq: number;
  items: DecryptedMessageItem[];
  unreadIncrements: Record<string, number>;
  flaggedKeyPeers: Record<string, boolean>;
  blockedTamperByPeer: Record<string, number>;
  latestTelemetry: TelemetryRecord[] | null;
}> {
  let maxSeq = 0;
  const ackIds: string[] = [];
  const items: DecryptedMessageItem[] = [];
  const unreadIncrements: Record<string, number> = {};
  const flaggedKeyPeers: Record<string, boolean> = {};
  const blockedTamperByPeer: Record<string, number> = {};
  let latestTelemetry: TelemetryRecord[] | null = null;

  for (const row of params.records) {
    if (row.seq > maxSeq) {
      maxSeq = row.seq;
    }
    if (row.recipient_id !== params.keys.userId) {
      continue;
    }
    if (isPlaintextDemoEnvelope(row.envelope)) {
      try {
        params.replayGuard.assertFresh(row.id);
      } catch {
        continue;
      }
      items.push({
        msgId: row.id,
        seq: Number(row.seq),
        peerId: row.sender_id,
        mine: false,
        suite: row.envelope.suite,
        text: row.envelope.plaintext,
        sentAt: row.envelope.sentAt,
        status: 'DELIVERED',
        metrics: { ecdhMs: 0, aeadMs: 0, signatureMs: 0, totalMs: 0 },
        envelope: row.envelope,
      });
      ackIds.push(row.id);
      if (params.activePeerId !== row.sender_id) {
        unreadIncrements[row.sender_id] = (unreadIncrements[row.sender_id] ?? 0) + 1;
      }
      continue;
    }
    try {
      const res = await decryptMessageEnvelope({
        envelope: row.envelope,
        recipientKeys: params.keys,
        replayGuard: params.replayGuard,
      });
      if (res.consumedOpkId !== null) {
        await deleteConsumedOpkLocal(params.keys.userId, row.envelope.suite, res.consumedOpkId);
      }
      const pinned = await getPinnedPeerIdentity(params.keys.userId, row.sender_id);
      if (pinned) {
        const expected =
          row.envelope.suite === 'ECC-25519-CHACHA-v1' ? pinned.ik25519SignPub : pinned.ikP256SignPub;
        if (expected !== row.envelope.senderIkSignPub) {
          flaggedKeyPeers[row.sender_id] = true;
        }
      }

      items.push({
        msgId: row.id,
        seq: Number(row.seq),
        peerId: row.sender_id,
        mine: false,
        suite: row.envelope.suite,
        text: res.plaintext,
        sentAt: row.envelope.sentAt,
        status: 'DELIVERED',
        metrics: res.metrics,
        envelope: row.envelope,
      });
      ackIds.push(row.id);

      latestTelemetry = await appendTelemetryRecord(params.keys.userId, {
        timestamp: new Date().toISOString(),
        msgId: row.id,
        direction: 'receive',
        suite: row.envelope.suite,
        curveLabel: getCurveDisplayLabel(row.envelope.suite),
        plaintextBytes: new TextEncoder().encode(res.plaintext).byteLength,
        ciphertextBytes: row.envelope.ciphertext.length,
        ...res.metrics,
      });

      if (params.activePeerId !== row.sender_id) {
        unreadIncrements[row.sender_id] = (unreadIncrements[row.sender_id] ?? 0) + 1;
      }
    } catch (err: unknown) {
      const reason = err instanceof CryptoValidationError ? err.code : 'ERR_DECRYPT_FAILED';
      console.warn('[ECC-E2EE] Rejected invalid envelope:', { msgId: row.id, reason });
      if (reason !== 'ERR_REPLAY_DETECTED') {
        blockedTamperByPeer[row.sender_id] = (blockedTamperByPeer[row.sender_id] ?? 0) + 1;
      }
    }
  }

  if (ackIds.length > 0) {
    void apiAckMessages(ackIds);
  }
  return { maxSeq, items, unreadIncrements, flaggedKeyPeers, blockedTamperByPeer, latestTelemetry };
}

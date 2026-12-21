import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { GET as auditGet } from '@/app/api/v1/messages/audit/route';
import { POST as ackPost } from '@/app/api/v1/messages/ack/route';
import { DELETE as messagesDelete, POST as messagesPost } from '@/app/api/v1/messages/route';
import { POST as loginPost } from '@/app/api/v1/auth/login/route';
import { generateDualSuiteRegistrationBundles } from '@/lib/crypto/keygen';
import { decryptMessageEnvelope, encryptMessageEnvelope, ReplayGuard } from '@/lib/crypto/protocol';
import type { DeviceKeyBundle, PeerPrekeyBundle } from '@/lib/crypto/types';
import { PLAINTEXT_DEMO_SUITE, type E2eeEnvelope } from '@/lib/protocol/schemas';
import { SESSION_COOKIE_NAME, signSessionJwt } from '@/lib/server/auth';
import { setDbExecutorForTests, type DbExecutor } from '@/lib/server/db/client';

const ALICE_ID = '11111111-1111-4111-8111-111111111111';
const BOB_ID = '22222222-2222-4222-8222-222222222222';
const MALLORY_ID = '33333333-3333-4333-8333-333333333333';

function createMockDb(): {
  executor: DbExecutor;
  rateHits: Map<string, number>;
  storedMessages: Map<string, Record<string, unknown>>;
} {
  const rateHits = new Map<string, number>();
  const storedMessages = new Map<string, Record<string, unknown>>();

  const executor: DbExecutor = {
    async query<T extends Record<string, unknown>>(sqlText: string, params: unknown[] = []): Promise<T[]> {
      // Enforce PostgreSQL extended query invariant: placeholders $1..$N must be contiguous and match params.length
      const usedIndices = new Set<number>();
      for (const match of sqlText.matchAll(/\$(\d+)/g)) {
        usedIndices.add(Number(match[1]));
      }
      if (usedIndices.size !== params.length) {
        throw new Error(`SQL placeholder count mismatch: used=${usedIndices.size}, params=${params.length}`);
      }
      for (let idx = 1; idx <= params.length; idx += 1) {
        if (!usedIndices.has(idx)) {
          throw new Error(`Missing contiguous SQL placeholder $${idx}`);
        }
      }

      if (sqlText.includes('INSERT INTO rate_limits')) {
        const key = String(params[0]);
        const next = (rateHits.get(key) ?? 0) + 1;
        rateHits.set(key, next);
        return [{ hit_count: next }] as unknown as T[];
      }
      if (sqlText.includes('UPDATE users SET last_seen_at')) {
        return [] as T[];
      }
      if (sqlText.includes('FROM users') && sqlText.includes('WHERE id = $1')) {
        const targetId = String(params[0]);
        if (targetId === ALICE_ID || targetId === BOB_ID) {
          return [{ id: targetId, username: targetId === ALICE_ID ? 'alice' : 'bob' }] as unknown as T[];
        }
        return [] as T[];
      }
      if (sqlText.includes('FROM users') && sqlText.includes('WHERE username = $1')) {
        return [] as T[];
      }
      if (sqlText.includes('INSERT INTO messages')) {
        const msgId = String(params[0]);
        const row = {
          seq: storedMessages.size + 1,
          id: msgId,
          sender_id: String(params[1]),
          recipient_id: String(params[2]),
          cipher_suite: String(params[3]),
          envelope: JSON.parse(String(params[4])),
          status: 'SENT',
          created_at: new Date().toISOString(),
          delivered_at: null,
        };
        storedMessages.set(msgId, row);
        return [row] as unknown as T[];
      }
      if (sqlText.includes('DELETE FROM messages') && sqlText.includes('WHERE id = $1 AND sender_id = $2')) {
        const msgId = String(params[0]);
        const senderId = String(params[1]);
        const msg = storedMessages.get(msgId);
        if (msg && msg.sender_id === senderId) {
          storedMessages.delete(msgId);
          return [{ id: msgId }] as unknown as T[];
        }
        return [] as T[];
      }
      if (sqlText.includes('FROM messages') && sqlText.includes('WHERE id = $1')) {
        const found = storedMessages.get(String(params[0]));
        return found ? ([found] as unknown as T[]) : ([] as T[]);
      }
      if (sqlText.includes('UPDATE messages')) {
        const ids = params[0] as string[];
        const recipientId = String(params[1]);
        const acked: Array<{ id: string }> = [];
        for (const id of ids) {
          const msg = storedMessages.get(id);
          if (msg && msg.recipient_id === recipientId) {
            msg.status = 'DELIVERED';
            acked.push({ id });
          }
        }
        return acked as unknown as T[];
      }
      return [] as T[];
    },
  };

  return { executor, rateHits, storedMessages };
}

function buildCookieRequest(url: string, init: { method: string; body?: string; jwt?: string }): NextRequest {
  const headers = new Headers({ 'content-type': 'application/json' });
  if (init.jwt) {
    headers.set('cookie', `${SESSION_COOKIE_NAME}=${init.jwt}`);
  }
  return new NextRequest(url, {
    method: init.method,
    headers,
    body: init.body,
  });
}

describe('Zero-Knowledge REST API Security & BOLA Suite', () => {
  beforeEach(() => {
    process.env.JWT_SECRET = 'test_only_jwt_signing_key_with_more_than_32_characters_here';
  });

  afterEach(() => {
    setDbExecutorForTests(null);
  });

  it('rejects unauthenticated requests with 401 JSend error', async () => {
    const req = buildCookieRequest('http://localhost/api/v1/messages', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    const res = await messagesPost(req);
    const json = (await res.json()) as { success: boolean; error: { code: string } };
    expect(res.status).toBe(401);
    expect(json.success).toBe(false);
    expect(json.error.code).toBe('UNAUTHORIZED');
  });

  it('enforces BOLA on message send, audit access, and ACK', async () => {
    const mockDb = createMockDb();
    setDbExecutorForTests(mockDb.executor);

    const aliceGen = await generateDualSuiteRegistrationBundles('alice', 2, false);
    const bobGen = await generateDualSuiteRegistrationBundles('bob', 2, false);
    const aliceKeys: DeviceKeyBundle = {
      userId: ALICE_ID,
      username: 'alice',
      keyVersion: 1,
      curve25519: aliceGen.curve25519,
      p256: aliceGen.p256,
    };
    const bobBundle: PeerPrekeyBundle = {
      userId: BOB_ID,
      username: 'bob',
      cipherSuite: 'ECC-25519-CHACHA-v1',
      keyVersion: 1,
      ikSignPub: bobGen.curve25519.ikSignPubB64,
      ikDhPub: bobGen.curve25519.ikDhPubB64,
      spkId: bobGen.curve25519.spkId,
      spkPub: bobGen.curve25519.spkPubB64,
      spkSig: bobGen.curve25519.spkSigB64,
      opk: { opkId: 1, pubKey: bobGen.curve25519.opkPrivateById[1].pubB64 },
    };
    const { envelope } = await encryptMessageEnvelope({
      senderKeys: aliceKeys,
      peerBundle: bobBundle,
      plaintext: 'BOLA protected payload',
    });

    const aliceJwt = await signSessionJwt({ userId: ALICE_ID, username: 'alice' });
    const malloryJwt = await signSessionJwt({ userId: MALLORY_ID, username: 'mallory' });
    const bobJwt = await signSessionJwt({ userId: BOB_ID, username: 'bob' });

    // Mallory attempts to send spoofing Alice's senderId -> 403 Forbidden
    const spoofRes = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: malloryJwt,
        body: JSON.stringify(envelope),
      }),
    );
    expect(spoofRes.status).toBe(403);

    // Alice sends legitimate encrypted envelope -> 201 Created
    const sendRes = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: aliceJwt,
        body: JSON.stringify(envelope),
      }),
    );
    expect(sendRes.status).toBe(201);

    // Mallory tries to inspect Alice-Bob encrypted DB record via /audit -> 403 Forbidden
    const malloryAudit = await auditGet(
      buildCookieRequest(`http://localhost/api/v1/messages/audit?messageId=${envelope.msgId}`, {
        method: 'GET',
        jwt: malloryJwt,
      }),
    );
    expect(malloryAudit.status).toBe(403);

    // Alice inspects her own encrypted record -> 200 OK with zero plaintext
    const aliceAudit = await auditGet(
      buildCookieRequest(`http://localhost/api/v1/messages/audit?messageId=${envelope.msgId}`, {
        method: 'GET',
        jwt: aliceJwt,
      }),
    );
    expect(aliceAudit.status).toBe(200);
    const auditBody = JSON.stringify(await aliceAudit.json());
    expect(auditBody).not.toContain('BOLA protected payload');

    // Alice cannot ACK Bob's message; only Bob can ACK it
    const wrongAck = await ackPost(
      buildCookieRequest('http://localhost/api/v1/messages/ack', {
        method: 'POST',
        jwt: aliceJwt,
        body: JSON.stringify({ messageIds: [envelope.msgId] }),
      }),
    );
    const wrongAckJson = (await wrongAck.json()) as { data: { acknowledgedIds: string[] } };
    expect(wrongAckJson.data.acknowledgedIds).toEqual([]);

    const bobAck = await ackPost(
      buildCookieRequest('http://localhost/api/v1/messages/ack', {
        method: 'POST',
        jwt: bobJwt,
        body: JSON.stringify({ messageIds: [envelope.msgId] }),
      }),
    );
    const bobAckJson = (await bobAck.json()) as { data: { acknowledgedIds: string[] } };
    expect(bobAckJson.data.acknowledgedIds).toEqual([envelope.msgId]);
  });

  it('rejects oversized >64KB envelopes with 413 PAYLOAD_TOO_LARGE', async () => {
    const mockDb = createMockDb();
    setDbExecutorForTests(mockDb.executor);
    const aliceJwt = await signSessionJwt({ userId: ALICE_ID, username: 'alice' });

    const oversizedBody = JSON.stringify({ junk: 'A'.repeat(70_000) });
    const res = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: aliceJwt,
        body: oversizedBody,
      }),
    );
    expect(res.status).toBe(413);
  });

  it('enforces SQL rate limiting on login after 5 attempts (429 RATE_LIMITED)', async () => {
    const mockDb = createMockDb();
    setDbExecutorForTests(mockDb.executor);
    const body = JSON.stringify({ username: 'alice', password: 'wrongpassword123' });

    for (let i = 0; i < 5; i += 1) {
      const res = await loginPost(
        buildCookieRequest('http://localhost/api/v1/auth/login', { method: 'POST', body }),
      );
      expect(res.status).toBe(401);
    }

    const blockedRes = await loginPost(
      buildCookieRequest('http://localhost/api/v1/auth/login', { method: 'POST', body }),
    );
    expect(blockedRes.status).toBe(429);
  });

  it('contrasts DB exposure & BOLA 403 across unencrypted vs ECC-encrypted modes', async () => {
    const mockDb = createMockDb();
    setDbExecutorForTests(mockDb.executor);

    const aliceGen = await generateDualSuiteRegistrationBundles('alice', 2, false);
    const bobGen = await generateDualSuiteRegistrationBundles('bob', 2, false);
    const aliceKeys: DeviceKeyBundle = {
      userId: ALICE_ID,
      username: 'alice',
      keyVersion: 1,
      curve25519: aliceGen.curve25519,
      p256: aliceGen.p256,
    };
    const bobKeys: DeviceKeyBundle = {
      userId: BOB_ID,
      username: 'bob',
      keyVersion: 1,
      curve25519: bobGen.curve25519,
      p256: bobGen.p256,
    };
    const bobBundle: PeerPrekeyBundle = {
      userId: BOB_ID,
      username: 'bob',
      cipherSuite: 'ECC-25519-CHACHA-v1',
      keyVersion: 1,
      ikSignPub: bobGen.curve25519.ikSignPubB64,
      ikDhPub: bobGen.curve25519.ikDhPubB64,
      spkId: bobGen.curve25519.spkId,
      spkPub: bobGen.curve25519.spkPubB64,
      spkSig: bobGen.curve25519.spkSigB64,
      opk: { opkId: 1, pubKey: bobGen.curve25519.opkPrivateById[1].pubB64 },
    };

    const aliceJwt = await signSessionJwt({ userId: ALICE_ID, username: 'alice' });
    const eveJwt = await signSessionJwt({ userId: MALLORY_ID, username: 'eve' });

    // Scenario 1: Plaintext mode — DB exposes plaintext, but API BOLA still blocks 3rd user Eve
    const plainMsgId = '44444444-4444-4444-8444-444444444444';
    const plainPayload = {
      v: 1,
      suite: PLAINTEXT_DEMO_SUITE,
      msgId: plainMsgId,
      senderId: ALICE_ID,
      recipientId: BOB_ID,
      plaintext: 'Chuyen khoan 50 trieu cho STK 123456',
      sentAt: new Date().toISOString(),
    };
    const eveSpoofPlain = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: eveJwt,
        body: JSON.stringify(plainPayload),
      }),
    );
    expect(eveSpoofPlain.status).toBe(403);

    const plainSend = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: aliceJwt,
        body: JSON.stringify(plainPayload),
      }),
    );
    expect(plainSend.status).toBe(201);

    const eveAuditPlain = await auditGet(
      buildCookieRequest(`http://localhost/api/v1/messages/audit?messageId=${plainMsgId}`, {
        method: 'GET',
        jwt: eveJwt,
      }),
    );
    expect(eveAuditPlain.status).toBe(403);

    // Compromised DB attacker reads plaintext directly from stored row
    const storedPlain = JSON.stringify(mockDb.storedMessages.get(plainMsgId));
    expect(storedPlain).toContain('Chuyen khoan 50 trieu cho STK 123456');

    // Scenario 2: ECC mode — DB stores zero plaintext, and flipping ciphertext is rejected by Bob
    const { envelope: eccEnvelope } = await encryptMessageEnvelope({
      senderKeys: aliceKeys,
      peerBundle: bobBundle,
      plaintext: 'Mat khau bi mat HUTECH2026',
    });
    const eccSend = await messagesPost(
      buildCookieRequest('http://localhost/api/v1/messages', {
        method: 'POST',
        jwt: aliceJwt,
        body: JSON.stringify(eccEnvelope),
      }),
    );
    expect(eccSend.status).toBe(201);

    const storedEcc = mockDb.storedMessages.get(eccEnvelope.msgId);
    expect(JSON.stringify(storedEcc)).not.toContain('Mat khau bi mat HUTECH2026');

    const originalCipher = (storedEcc!.envelope as E2eeEnvelope).ciphertext;
    const tamperedEcc: E2eeEnvelope = {
      ...(storedEcc!.envelope as E2eeEnvelope),
      ciphertext: `${originalCipher[0] === 'A' ? 'B' : 'A'}${originalCipher.slice(1)}`,
    };
    const bobReplayGuard = new ReplayGuard();
    // Bob decrypts authentic message first, then tampered in-place update with same msgId must still fail signature check
    const authentic = await decryptMessageEnvelope({
      envelope: storedEcc!.envelope as E2eeEnvelope,
      recipientKeys: bobKeys,
      replayGuard: bobReplayGuard,
    });
    expect(authentic.plaintext).toBe('Mat khau bi mat HUTECH2026');

    await expect(
      decryptMessageEnvelope({
        envelope: tamperedEcc,
        recipientKeys: bobKeys,
        replayGuard: bobReplayGuard,
      }),
    ).rejects.toThrow('Verify-before-Decrypt rejected envelope');

    // Recall BOLA: Eve cannot recall Alice's message (403); Alice can recall her own message (200)
    const eveRecall = await messagesDelete(
      buildCookieRequest(`http://localhost/api/v1/messages?messageId=${plainMsgId}`, {
        method: 'DELETE',
        jwt: eveJwt,
      }),
    );
    expect(eveRecall.status).toBe(403);

    const aliceRecall = await messagesDelete(
      buildCookieRequest(`http://localhost/api/v1/messages?messageId=${plainMsgId}`, {
        method: 'DELETE',
        jwt: aliceJwt,
      }),
    );
    expect(aliceRecall.status).toBe(200);
    expect(mockDb.storedMessages.has(plainMsgId)).toBe(false);
  });
});

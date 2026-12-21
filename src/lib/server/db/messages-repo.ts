import type { WireMessageEnvelope } from '@/lib/protocol/schemas';
import { ensureSchema, getSql } from '@/lib/server/db/client';

export interface StoredMessageRow extends Record<string, unknown> {
  seq: number;
  id: string;
  sender_id: string;
  recipient_id: string;
  cipher_suite: string;
  envelope: WireMessageEnvelope;
  status: 'SENT' | 'DELIVERED';
  created_at: string;
  delivered_at: string | null;
}

export async function insertEncryptedMessage(envelope: WireMessageEnvelope): Promise<{
  seq: number;
  id: string;
  status: 'SENT' | 'DELIVERED';
  createdAt: string;
}> {
  await ensureSchema();
  const rows = await getSql().query<{
    seq: number;
    id: string;
    status: 'SENT' | 'DELIVERED';
    created_at: string;
  }>(
    `INSERT INTO messages (id, sender_id, recipient_id, cipher_suite, envelope)
     VALUES ($1, $2, $3, $4, $5::jsonb)
     ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id
     RETURNING seq, id, status, created_at`,
    [
      envelope.msgId,
      envelope.senderId,
      envelope.recipientId,
      envelope.suite,
      JSON.stringify(envelope),
    ],
  );
  const row = rows[0];
  return {
    seq: Number(row.seq),
    id: row.id,
    status: row.status,
    createdAt: row.created_at,
  };
}

export async function listEncryptedMessagesForUser(params: {
  userId: string;
  peerId?: string;
  afterSeq?: number;
  limit?: number;
}): Promise<StoredMessageRow[]> {
  await ensureSchema();
  const safeLimit = Math.min(Math.max(1, params.limit ?? 50), 100);
  const afterSeq = Math.max(0, params.afterSeq ?? 0);

  if (params.peerId) {
    return getSql().query<StoredMessageRow>(
      `SELECT seq, id, sender_id, recipient_id, cipher_suite, envelope, status, created_at, delivered_at
       FROM messages
       WHERE seq > $1
         AND ((sender_id = $2 AND recipient_id = $3) OR (sender_id = $3 AND recipient_id = $2))
       ORDER BY seq ASC
       LIMIT $4`,
      [afterSeq, params.userId, params.peerId, safeLimit],
    );
  }

  return getSql().query<StoredMessageRow>(
    `SELECT seq, id, sender_id, recipient_id, cipher_suite, envelope, status, created_at, delivered_at
     FROM messages
     WHERE seq > $1 AND (sender_id = $2 OR recipient_id = $2)
     ORDER BY seq ASC
     LIMIT $3`,
    [afterSeq, params.userId, safeLimit],
  );
}

/** Updates message delivery state strictly when authenticated user is the recipient (BOLA check). */
export async function ackMessagesForRecipient(
  recipientId: string,
  messageIds: readonly string[],
): Promise<string[]> {
  await ensureSchema();
  const rows = await getSql().query<{ id: string }>(
    `UPDATE messages
     SET status = 'DELIVERED', delivered_at = COALESCE(delivered_at, NOW())
     WHERE id = ANY($1::uuid[]) AND recipient_id = $2
     RETURNING id`,
    [messageIds, recipientId],
  );
  return rows.map((r) => r.id);
}

export async function getMessageAuditForUser(params: {
  userId: string;
  messageId?: string;
  peerId?: string;
}): Promise<{ found: StoredMessageRow | null; forbidden: boolean }> {
  await ensureSchema();
  const db = getSql();
  if (params.messageId) {
    const rows = await db.query<StoredMessageRow>(
      `SELECT seq, id, sender_id, recipient_id, cipher_suite, envelope, status, created_at, delivered_at
       FROM messages
       WHERE id = $1
       LIMIT 1`,
      [params.messageId],
    );
    const row = rows[0];
    if (!row) {
      return { found: null, forbidden: false };
    }
    if (row.sender_id !== params.userId && row.recipient_id !== params.userId) {
      return { found: null, forbidden: true };
    }
    return { found: row, forbidden: false };
  }

  if (params.peerId) {
    const rows = await db.query<StoredMessageRow>(
      `SELECT seq, id, sender_id, recipient_id, cipher_suite, envelope, status, created_at, delivered_at
       FROM messages
       WHERE (sender_id = $1 AND recipient_id = $2) OR (sender_id = $2 AND recipient_id = $1)
       ORDER BY seq DESC
       LIMIT 1`,
      [params.userId, params.peerId],
    );
    return { found: rows[0] ?? null, forbidden: false };
  }

  return { found: null, forbidden: false };
}

export async function deleteMessageForSender(
  senderId: string,
  messageId: string,
): Promise<boolean> {
  await ensureSchema();
  const rows = await getSql().query<{ id: string }>(
    `DELETE FROM messages
     WHERE id = $1 AND sender_id = $2
     RETURNING id`,
    [messageId, senderId],
  );
  return rows.length > 0;
}

export async function clearConversationForUser(
  userId: string,
  peerId: string,
): Promise<number> {
  await ensureSchema();
  const rows = await getSql().query<{ id: string }>(
    `DELETE FROM messages
     WHERE (sender_id = $1 AND recipient_id = $2)
        OR (sender_id = $2 AND recipient_id = $1)
     RETURNING id`,
    [userId, peerId],
  );
  return rows.length;
}

export async function pollIncomingMessagesAndReceipts(params: {
  userId: string;
  afterSeq: number;
  limit?: number;
}): Promise<{
  incoming: StoredMessageRow[];
  deliveredIds: string[];
  activeIds: string[];
}> {
  await ensureSchema();
  const safeLimit = Math.min(Math.max(1, params.limit ?? 50), 100);
  const db = getSql();

  const incoming = await db.query<StoredMessageRow>(
    `SELECT seq, id, sender_id, recipient_id, cipher_suite, envelope, status, created_at, delivered_at
     FROM messages
     WHERE recipient_id = $1 AND seq > $2
     ORDER BY seq ASC
     LIMIT $3`,
    [params.userId, params.afterSeq, safeLimit],
  );

  const receipts = await db.query<{ id: string }>(
    `SELECT id
     FROM messages
     WHERE sender_id = $1
       AND status = 'DELIVERED'
       AND delivered_at >= NOW() - INTERVAL '30 seconds'
     ORDER BY seq DESC
     LIMIT 50`,
    [params.userId],
  );

  const activeRows = await db.query<{ id: string }>(
    `SELECT id
     FROM messages
     WHERE sender_id = $1 OR recipient_id = $1
     ORDER BY seq DESC
     LIMIT 100`,
    [params.userId],
  );

  return {
    incoming,
    deliveredIds: receipts.map((r) => r.id),
    activeIds: activeRows.map((r) => r.id),
  };
}

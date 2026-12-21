import { NextRequest } from 'next/server';
import { z } from 'zod';
import {
  MAX_ENVELOPE_BYTES,
  MAX_PAGE_LIMIT,
  wireMessageEnvelopeSchema,
} from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { requireAuth } from '@/lib/server/auth';
import {
  clearConversationForUser,
  deleteMessageForSender,
  insertEncryptedMessage,
  listEncryptedMessagesForUser,
} from '@/lib/server/db/messages-repo';
import { findUserById, touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { enforceRateLimit } from '@/lib/server/rate-limit';
import { getClientIp, readBoundedJsonBody } from '@/lib/server/request-guard';

const uuidSchema = z.string().uuid();

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const clientIp = getClientIp(req);
  try {
    const rate = await enforceRateLimit(`msg-send:${auth.userId}`, 120, 60);
    if (!rate.allowed) {
      writeAuditLog({ eventType: 'RATE_LIMIT_BLOCKED', userId: auth.userId, clientIp, status: 'denied', detail: 'messages' });
      return jsendError('RATE_LIMITED', 'Message rate limit exceeded', 429);
    }

    const bodyResult = await readBoundedJsonBody(req, MAX_ENVELOPE_BYTES);
    if (!bodyResult.ok) {
      return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
    }

    const parsed = wireMessageEnvelopeSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return jsendError('VALIDATION_ERROR', 'Malformed encrypted envelope', 400);
    }

    if (parsed.data.senderId !== auth.userId) {
      writeAuditLog({ eventType: 'BOLA_FORBIDDEN', userId: auth.userId, clientIp, status: 'denied', detail: 'senderId mismatch' });
      return jsendError('FORBIDDEN', 'Sender identity does not match active session', 403);
    }

    const recipient = await findUserById(parsed.data.recipientId);
    if (!recipient) {
      return jsendError('NOT_FOUND', 'Recipient account not found', 404);
    }

    await touchUserLastSeen(auth.userId);
    const saved = await insertEncryptedMessage(parsed.data);
    writeAuditLog({ eventType: 'MESSAGE_RELAYED', userId: auth.userId, clientIp, status: 'ok', detail: saved.id });
    return jsendSuccess(saved, 'Encrypted envelope stored', 201);
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: auth.userId,
      clientIp,
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'message relay failed',
    });
    return jsendError('INTERNAL_ERROR', 'Failed relaying encrypted message', 500);
  }
}

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const peerIdParam = req.nextUrl.searchParams.get('peerId') ?? undefined;
  if (peerIdParam !== undefined && !uuidSchema.safeParse(peerIdParam).success) {
    return jsendError('VALIDATION_ERROR', 'Invalid peer identifier', 400);
  }

  const afterSeqRaw = Number(req.nextUrl.searchParams.get('afterSeq') ?? '0');
  const limitRaw = Number(req.nextUrl.searchParams.get('limit') ?? '50');
  const afterSeq = Number.isFinite(afterSeqRaw) ? Math.max(0, afterSeqRaw) : 0;
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(1, limitRaw), MAX_PAGE_LIMIT) : 50;

  try {
    await touchUserLastSeen(auth.userId);
    const messages = await listEncryptedMessagesForUser({
      userId: auth.userId,
      peerId: peerIdParam,
      afterSeq,
      limit,
    });
    return jsendSuccess({ messages }, 'Encrypted messages retrieved');
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: auth.userId,
      clientIp: getClientIp(req),
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'message fetch failed',
    });
    return jsendError('INTERNAL_ERROR', 'Failed fetching messages', 500);
  }
}

export async function DELETE(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const clientIp = getClientIp(req);
  const messageId = req.nextUrl.searchParams.get('messageId');
  const peerId = req.nextUrl.searchParams.get('peerId');

  try {
    const rate = await enforceRateLimit(`msg-del:${auth.userId}`, 60, 60);
    if (!rate.allowed) {
      return jsendError('RATE_LIMITED', 'Delete rate limit exceeded', 429);
    }

    if (messageId) {
      if (!uuidSchema.safeParse(messageId).success) {
        return jsendError('VALIDATION_ERROR', 'Invalid message identifier', 400);
      }
      const deleted = await deleteMessageForSender(auth.userId, messageId);
      if (!deleted) {
        return jsendError('FORBIDDEN', 'Only the message sender can recall this message', 403);
      }
      return jsendSuccess({ deletedCount: 1, messageId }, 'Message recalled');
    }

    if (peerId) {
      if (!uuidSchema.safeParse(peerId).success) {
        return jsendError('VALIDATION_ERROR', 'Invalid peer identifier', 400);
      }
      const deletedCount = await clearConversationForUser(auth.userId, peerId);
      return jsendSuccess({ deletedCount, peerId }, 'Conversation cleared');
    }

    return jsendError('VALIDATION_ERROR', 'Either messageId or peerId is required', 400);
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: auth.userId,
      clientIp,
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'message delete failed',
    });
    return jsendError('INTERNAL_ERROR', 'Failed deleting message', 500);
  }
}

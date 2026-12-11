import { NextRequest } from 'next/server';
import { z } from 'zod';
import { writeAuditLog } from '@/lib/server/audit-log';
import { requireAuth } from '@/lib/server/auth';
import { getMessageAuditForUser } from '@/lib/server/db/messages-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { getClientIp } from '@/lib/server/request-guard';

const uuidSchema = z.string().uuid();

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const messageId = req.nextUrl.searchParams.get('messageId') ?? undefined;
  const peerId = req.nextUrl.searchParams.get('peerId') ?? undefined;

  if (messageId !== undefined && !uuidSchema.safeParse(messageId).success) {
    return jsendError('VALIDATION_ERROR', 'Invalid message identifier', 400);
  }
  if (peerId !== undefined && !uuidSchema.safeParse(peerId).success) {
    return jsendError('VALIDATION_ERROR', 'Invalid peer identifier', 400);
  }
  if (!messageId && !peerId) {
    return jsendError('VALIDATION_ERROR', 'Provide messageId or peerId', 400);
  }

  try {
    const result = await getMessageAuditForUser({ userId: auth.userId, messageId, peerId });
    if (result.forbidden) {
      writeAuditLog({
        eventType: 'BOLA_FORBIDDEN',
        userId: auth.userId,
        clientIp: getClientIp(req),
        status: 'denied',
        detail: `audit:${messageId ?? peerId}`,
      });
      return jsendError('FORBIDDEN', 'Access denied to external message record', 403);
    }
    if (!result.found) {
      return jsendError('NOT_FOUND', 'Encrypted record not found', 404);
    }

    return jsendSuccess(
      {
        record: {
          seq: Number(result.found.seq),
          id: result.found.id,
          senderId: result.found.sender_id,
          recipientId: result.found.recipient_id,
          cipherSuite: result.found.cipher_suite,
          status: result.found.status,
          createdAt: result.found.created_at,
          deliveredAt: result.found.delivered_at,
          envelope: result.found.envelope,
        },
      },
      'Encrypted Neon database record retrieved',
    );
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed reading audit record', 500);
  }
}

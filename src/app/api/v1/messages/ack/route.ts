import { NextRequest } from 'next/server';
import { ackMessageRequestSchema } from '@/lib/protocol/schemas';
import { requireAuth } from '@/lib/server/auth';
import { ackMessagesForRecipient } from '@/lib/server/db/messages-repo';
import { touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { readBoundedJsonBody } from '@/lib/server/request-guard';

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const bodyResult = await readBoundedJsonBody(req);
  if (!bodyResult.ok) {
    return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
  }

  const parsed = ackMessageRequestSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return jsendError('VALIDATION_ERROR', 'Invalid acknowledgment payload', 400);
  }

  try {
    await touchUserLastSeen(auth.userId);
    const acknowledgedIds = await ackMessagesForRecipient(auth.userId, parsed.data.messageIds);
    return jsendSuccess({ acknowledgedIds }, 'Delivery acknowledged');
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed acknowledging messages', 500);
  }
}

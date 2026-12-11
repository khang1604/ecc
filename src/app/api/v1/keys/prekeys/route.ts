import { NextRequest } from 'next/server';
import { prekeyRefillRequestSchema } from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { requireAuth } from '@/lib/server/auth';
import { ensureSchema } from '@/lib/server/db/client';
import { insertOpkBatch } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { enforceRateLimit } from '@/lib/server/rate-limit';
import { getClientIp, readBoundedJsonBody } from '@/lib/server/request-guard';

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const clientIp = getClientIp(req);
  try {
    const rate = await enforceRateLimit(`opk-refill:${auth.userId}`, 10, 60);
    if (!rate.allowed) {
      return jsendError('RATE_LIMITED', 'Rate limit exceeded', 429);
    }

    const bodyResult = await readBoundedJsonBody(req);
    if (!bodyResult.ok) {
      return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
    }

    const parsed = prekeyRefillRequestSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return jsendError('VALIDATION_ERROR', 'Invalid prekey refill payload', 400);
    }

    await ensureSchema();
    await insertOpkBatch(auth.userId, parsed.data.cipherSuite, parsed.data.oneTimePrekeys);
    writeAuditLog({ eventType: 'OPK_REFILL', userId: auth.userId, clientIp, status: 'ok', detail: parsed.data.cipherSuite });
    return jsendSuccess({ inserted: parsed.data.oneTimePrekeys.length }, 'One-time prekeys uploaded');
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed storing prekeys', 500);
  }
}

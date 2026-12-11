import { NextRequest } from 'next/server';
import { keyResetRequestSchema } from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { requireAuth } from '@/lib/server/auth';
import { resetUserDeviceKeys } from '@/lib/server/db/users-repo';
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
    const rate = await enforceRateLimit(`key-reset:${auth.userId}`, 10, 60);
    if (!rate.allowed) {
      return jsendError('RATE_LIMITED', 'Key reset rate limit exceeded', 429);
    }

    const bodyResult = await readBoundedJsonBody(req);
    if (!bodyResult.ok) {
      return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
    }

    const parsed = keyResetRequestSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return jsendError('VALIDATION_ERROR', 'Invalid key reset payload', 400);
    }

    const keyVersion = await resetUserDeviceKeys(auth.userId, parsed.data.bundles);
    writeAuditLog({ eventType: 'KEY_RESET', userId: auth.userId, clientIp, status: 'ok' });
    return jsendSuccess({ keyVersion }, 'Device keys rotated');
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: auth.userId,
      clientIp,
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'key reset failed',
    });
    return jsendError('INTERNAL_ERROR', 'Failed resetting device keys', 500);
  }
}

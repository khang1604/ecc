import { NextRequest } from 'next/server';
import { z } from 'zod';
import { cipherSuiteSchema } from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { requireAuth } from '@/lib/server/auth';
import { fetchPeerPrekeyBundleWithAtomicPop } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { enforceRateLimit } from '@/lib/server/rate-limit';
import { getClientIp } from '@/lib/server/request-guard';

const uuidParamSchema = z.string().uuid();

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ userId: string }> },
) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const clientIp = getClientIp(req);
  const { userId } = await context.params;
  if (!uuidParamSchema.safeParse(userId).success) {
    return jsendError('VALIDATION_ERROR', 'Invalid target user identifier', 400);
  }

  const suiteParam = req.nextUrl.searchParams.get('suite') ?? 'ECC-25519-CHACHA-v1';
  const parsedSuite = cipherSuiteSchema.safeParse(suiteParam);
  if (!parsedSuite.success) {
    return jsendError('VALIDATION_ERROR', 'Unsupported cipher suite', 400);
  }

  try {
    const rate = await enforceRateLimit(`prekey:${auth.userId}`, 30, 60);
    if (!rate.allowed) {
      writeAuditLog({ eventType: 'RATE_LIMIT_BLOCKED', userId: auth.userId, clientIp, status: 'denied', detail: 'prekey-bundle' });
      return jsendError('RATE_LIMITED', 'Prekey fetch rate limit exceeded', 429);
    }

    const bundle = await fetchPeerPrekeyBundleWithAtomicPop(userId, parsedSuite.data);
    if (!bundle) {
      return jsendError('NOT_FOUND', 'Peer prekey bundle not found', 404);
    }
    if (!bundle.opk) {
      writeAuditLog({ eventType: 'OPK_DEPLETED', userId: bundle.userId, clientIp, status: 'ok', detail: parsedSuite.data });
    }
    return jsendSuccess({ bundle }, 'Prekey bundle retrieved');
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed retrieving prekey bundle', 500);
  }
}

import { NextRequest } from 'next/server';
import { registerRequestSchema } from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { attachSessionCookie, hashPassword, signSessionJwt } from '@/lib/server/auth';
import { createUserWithBundles, findUserByUsername } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { enforceRateLimit } from '@/lib/server/rate-limit';
import { getClientIp, readBoundedJsonBody } from '@/lib/server/request-guard';

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  try {
    const rate = await enforceRateLimit(`register:${clientIp}`, 5, 900);
    if (!rate.allowed) {
      writeAuditLog({ eventType: 'RATE_LIMIT_BLOCKED', userId: null, clientIp, status: 'denied', detail: 'register' });
      return jsendError('RATE_LIMITED', 'Too many registration attempts', 429);
    }

    const bodyResult = await readBoundedJsonBody(req);
    if (!bodyResult.ok) {
      return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
    }

    const parsed = registerRequestSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return jsendError('VALIDATION_ERROR', 'Invalid registration payload', 400);
    }

    const existing = await findUserByUsername(parsed.data.username);
    if (existing) {
      return jsendError('USERNAME_TAKEN', 'Username is already registered', 409);
    }

    const userId = globalThis.crypto.randomUUID();
    const passwordHash = await hashPassword(parsed.data.password);
    const created = await createUserWithBundles({
      id: userId,
      username: parsed.data.username,
      passwordHash,
      bundles: parsed.data.bundles,
    });

    const token = await signSessionJwt({ userId: created.id, username: created.username });
    const response = jsendSuccess(
      {
        user: {
          id: created.id,
          username: created.username,
          keyVersion: Number(created.key_version),
        },
      },
      'Account registered',
      201,
    );
    attachSessionCookie(response, token);
    writeAuditLog({ eventType: 'AUTH_REGISTER_SUCCESS', userId: created.id, clientIp, status: 'ok' });
    return response;
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: null,
      clientIp,
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'register failed',
    });
    return jsendError('INTERNAL_ERROR', 'Registration failed', 500);
  }
}

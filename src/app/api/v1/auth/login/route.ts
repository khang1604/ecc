import { NextRequest } from 'next/server';
import { loginRequestSchema } from '@/lib/protocol/schemas';
import { writeAuditLog } from '@/lib/server/audit-log';
import { attachSessionCookie, signSessionJwt, verifyPassword } from '@/lib/server/auth';
import { findUserByUsername, touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { enforceRateLimit } from '@/lib/server/rate-limit';
import { getClientIp, readBoundedJsonBody } from '@/lib/server/request-guard';

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  try {
    const bodyResult = await readBoundedJsonBody(req);
    if (!bodyResult.ok) {
      return jsendError(bodyResult.code, bodyResult.message, bodyResult.status);
    }

    const parsed = loginRequestSchema.safeParse(bodyResult.data);
    if (!parsed.success) {
      return jsendError('VALIDATION_ERROR', 'Invalid credentials format', 400);
    }

    const bucketKey = `login:${clientIp}:${parsed.data.username}`;
    const rate = await enforceRateLimit(bucketKey, 5, 900);
    if (!rate.allowed) {
      writeAuditLog({ eventType: 'RATE_LIMIT_BLOCKED', userId: null, clientIp, status: 'denied', detail: 'login' });
      return jsendError('RATE_LIMITED', 'Too many login attempts', 429);
    }

    const user = await findUserByUsername(parsed.data.username);
    if (!user || !(await verifyPassword(parsed.data.password, user.password_hash))) {
      writeAuditLog({ eventType: 'AUTH_LOGIN_FAILED', userId: user?.id ?? null, clientIp, status: 'denied' });
      return jsendError('INVALID_CREDENTIALS', 'Invalid username or password', 401);
    }

    await touchUserLastSeen(user.id);
    const token = await signSessionJwt({ userId: user.id, username: user.username });
    const response = jsendSuccess(
      {
        user: {
          id: user.id,
          username: user.username,
          keyVersion: Number(user.key_version),
          ik25519SignPub: user.ik_25519_sign_pub,
          ikP256SignPub: user.ik_p256_sign_pub,
        },
      },
      'Authenticated',
    );
    attachSessionCookie(response, token);
    writeAuditLog({ eventType: 'AUTH_LOGIN_SUCCESS', userId: user.id, clientIp, status: 'ok' });
    return response;
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'INTERNAL_ERROR',
      userId: null,
      clientIp,
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'login failed',
    });
    return jsendError('INTERNAL_ERROR', 'Authentication failed', 500);
  }
}

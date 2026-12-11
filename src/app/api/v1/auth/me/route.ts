import { NextRequest } from 'next/server';
import { requireAuth } from '@/lib/server/auth';
import { findUserById, getRemainingOpkCounts, touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  try {
    const user = await findUserById(auth.userId);
    if (!user) {
      return jsendError('UNAUTHORIZED', 'Session user not found', 401);
    }
    await touchUserLastSeen(user.id);
    const opkCounts = await getRemainingOpkCounts(user.id);
    return jsendSuccess(
      {
        user: {
          id: user.id,
          username: user.username,
          keyVersion: Number(user.key_version),
          ik25519SignPub: user.ik_25519_sign_pub,
          ikP256SignPub: user.ik_p256_sign_pub,
        },
        opkCounts,
      },
      'Session active',
    );
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed fetching profile', 500);
  }
}

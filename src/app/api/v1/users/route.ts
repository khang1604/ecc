import { NextRequest } from 'next/server';
import { MAX_PAGE_LIMIT } from '@/lib/protocol/schemas';
import { requireAuth } from '@/lib/server/auth';
import { listDirectoryUsers, touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const query = req.nextUrl.searchParams.get('q') ?? '';
  const rawLimit = Number(req.nextUrl.searchParams.get('limit') ?? '50');
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, rawLimit), MAX_PAGE_LIMIT) : 50;

  try {
    await touchUserLastSeen(auth.userId);
    const users = await listDirectoryUsers(auth.userId, query, limit);
    return jsendSuccess({ users }, 'Directory retrieved');
  } catch {
    return jsendError('INTERNAL_ERROR', 'Failed listing users', 500);
  }
}

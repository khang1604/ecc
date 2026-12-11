import { NextRequest } from 'next/server';
import { writeAuditLog } from '@/lib/server/audit-log';
import { clearSessionCookie, requireAuth } from '@/lib/server/auth';
import { jsendSuccess } from '@/lib/server/jsend';
import { getClientIp } from '@/lib/server/request-guard';

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req);
  const response = jsendSuccess({ loggedOut: true }, 'Logged out');
  clearSessionCookie(response);
  writeAuditLog({
    eventType: 'AUTH_LOGOUT',
    userId: auth?.userId ?? null,
    clientIp: getClientIp(req),
    status: 'ok',
  });
  return response;
}

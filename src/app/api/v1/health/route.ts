import { NextRequest } from 'next/server';
import { writeAuditLog } from '@/lib/server/audit-log';
import { ensureSchema, getSql } from '@/lib/server/db/client';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';
import { getClientIp } from '@/lib/server/request-guard';

export async function GET(req: NextRequest) {
  try {
    if (process.env.DATABASE_URL || process.env.POSTGRES_URL) {
      await ensureSchema();
      await getSql().query('SELECT 1 AS ok');
    }
    return jsendSuccess({ status: 'ok', runtime: 'nodejs' }, 'Service healthy');
  } catch (err: unknown) {
    writeAuditLog({
      eventType: 'HEALTH_CHECK_FAILED',
      userId: null,
      clientIp: getClientIp(req),
      status: 'error',
      detail: err instanceof Error ? err.message.slice(0, 180) : 'unknown',
    });
    return jsendError('HEALTH_CHECK_FAILED', 'Database connectivity check failed', 503);
  }
}

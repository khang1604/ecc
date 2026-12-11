import { ensureSchema, getSql } from '@/lib/server/db/client';
import { jsendError, jsendSuccess } from '@/lib/server/jsend';

export async function GET() {
  try {
    if (process.env.DATABASE_URL) {
      await ensureSchema();
      await getSql().query('SELECT 1 AS ok');
    }
    return jsendSuccess({ status: 'ok', runtime: 'nodejs' }, 'Service healthy');
  } catch {
    return jsendError('HEALTH_CHECK_FAILED', 'Database connectivity check failed', 503);
  }
}

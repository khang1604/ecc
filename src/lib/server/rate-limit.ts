import { ensureSchema, getSql } from '@/lib/server/db/client';

export interface RateLimitDecision {
  allowed: boolean;
  hitCount: number;
}

/**
 * Enforces an atomic SQL-backed sliding/fixed window counter on Postgres.
 */
export async function enforceRateLimit(
  bucketKey: string,
  maxHits: number,
  windowSeconds: number,
): Promise<RateLimitDecision> {
  await ensureSchema();
  const db = getSql();
  const rows = await db.query<{ hit_count: number }>(
    `INSERT INTO rate_limits (bucket_key, hit_count, window_reset_at)
     VALUES ($1::varchar, 1, NOW() + make_interval(secs => $2::double precision))
     ON CONFLICT (bucket_key) DO UPDATE SET
       hit_count = CASE
         WHEN rate_limits.window_reset_at <= NOW() THEN 1
         ELSE rate_limits.hit_count + 1
       END,
       window_reset_at = CASE
         WHEN rate_limits.window_reset_at <= NOW() THEN NOW() + make_interval(secs => $2::double precision)
         ELSE rate_limits.window_reset_at
       END
     RETURNING hit_count`,
    [bucketKey.slice(0, 160), windowSeconds],
  );

  const hitCount = Number(rows[0]?.hit_count ?? 1);
  return {
    allowed: hitCount <= maxHits,
    hitCount,
  };
}

import { neon } from '@neondatabase/serverless';

export interface DbExecutor {
  query<T extends Record<string, unknown>>(sqlText: string, params?: unknown[]): Promise<T[]>;
}

const DB_QUERY_TIMEOUT_MS = 8000;

let cachedExecutor: DbExecutor | null = null;
let testExecutorOverride: DbExecutor | null = null;
let schemaReadyPromise: Promise<void> | null = null;

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Database query timed out')), timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username VARCHAR(32) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    ik_25519_sign_pub TEXT NOT NULL,
    ik_25519_dh_pub TEXT NOT NULL,
    ik_p256_sign_pub TEXT NOT NULL,
    ik_p256_dh_pub TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS signed_prekeys (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cipher_suite VARCHAR(32) NOT NULL,
    spk_id INTEGER NOT NULL,
    spk_pub TEXT NOT NULL,
    spk_sig TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, cipher_suite)
  )`,
  `CREATE TABLE IF NOT EXISTS one_time_prekeys (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cipher_suite VARCHAR(32) NOT NULL,
    opk_id INTEGER NOT NULL,
    opk_pub TEXT NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consumed_at TIMESTAMPTZ,
    UNIQUE (user_id, cipher_suite, opk_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_opk_available
    ON one_time_prekeys (user_id, cipher_suite, opk_id)
    WHERE consumed = FALSE`,
  `CREATE TABLE IF NOT EXISTS messages (
    seq BIGSERIAL UNIQUE NOT NULL,
    id UUID PRIMARY KEY,
    sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cipher_suite VARCHAR(32) NOT NULL,
    envelope JSONB NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'SENT',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
  )`,
  `CREATE INDEX IF NOT EXISTS idx_messages_recipient_seq ON messages (recipient_id, seq)`,
  `CREATE INDEX IF NOT EXISTS idx_messages_pair_seq ON messages (sender_id, recipient_id, seq DESC)`,
  `CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key VARCHAR(160) PRIMARY KEY,
    hit_count INTEGER NOT NULL,
    window_reset_at TIMESTAMPTZ NOT NULL
  )`,
];

/** Returns a lazily-initialized Neon Serverless executor (safe during next build). */
export function getSql(): DbExecutor {
  if (testExecutorOverride) {
    return testExecutorOverride;
  }
  if (!cachedExecutor) {
    const dbUrl = process.env.DATABASE_URL ?? process.env.POSTGRES_URL;
    if (!dbUrl) {
      throw new Error('DATABASE_URL or POSTGRES_URL environment variable is not configured');
    }
    const neonClient = neon(dbUrl);
    cachedExecutor = {
      async query<T extends Record<string, unknown>>(sqlText: string, params: unknown[] = []): Promise<T[]> {
        const rows = await withTimeout(neonClient.query(sqlText, params), DB_QUERY_TIMEOUT_MS);
        return rows as T[];
      },
    };
  }
  return cachedExecutor;
}

export async function ensureSchema(): Promise<void> {
  if (testExecutorOverride) {
    return;
  }
  if (!schemaReadyPromise) {
    schemaReadyPromise = (async () => {
      const db = getSql();
      for (const stmt of SCHEMA_STATEMENTS) {
        await db.query(stmt);
      }
    })().catch((err: unknown) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  return schemaReadyPromise;
}

export function setDbExecutorForTests(executor: DbExecutor | null): void {
  testExecutorOverride = executor;
}

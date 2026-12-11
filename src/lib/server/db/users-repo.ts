import type { CipherSuiteId, SuiteKeyBundleUpload } from '@/lib/protocol/schemas';
import { ensureSchema, getSql } from '@/lib/server/db/client';

export interface UserRecord extends Record<string, unknown> {
  id: string;
  username: string;
  password_hash: string;
  ik_25519_sign_pub: string;
  ik_25519_dh_pub: string;
  ik_p256_sign_pub: string;
  ik_p256_dh_pub: string;
  key_version: number;
  last_seen_at: string;
  created_at: string;
}

export interface DirectoryUserItem {
  id: string;
  username: string;
  ik25519SignPub: string;
  ikP256SignPub: string;
  keyVersion: number;
  online: boolean;
  lastSeenAt: string;
}

function splitSuites(bundles: readonly SuiteKeyBundleUpload[]): {
  c25519: SuiteKeyBundleUpload;
  p256: SuiteKeyBundleUpload;
} {
  const c25519 = bundles.find((b) => b.cipherSuite === 'ECC-25519-CHACHA-v1');
  const p256 = bundles.find((b) => b.cipherSuite === 'ECC-P256-AESGCM-v1');
  if (!c25519 || !p256) {
    throw new Error('Missing Curve25519 or NIST P-256 key bundle');
  }
  return { c25519, p256 };
}

export async function findUserByUsername(username: string): Promise<UserRecord | null> {
  await ensureSchema();
  const db = getSql();
  const rows = await db.query<UserRecord>(
    `SELECT id, username, password_hash, ik_25519_sign_pub, ik_25519_dh_pub,
            ik_p256_sign_pub, ik_p256_dh_pub, key_version, last_seen_at, created_at
     FROM users
     WHERE username = $1
     LIMIT 1`,
    [username.toLowerCase()],
  );
  return rows[0] ?? null;
}

export async function findUserById(userId: string): Promise<UserRecord | null> {
  await ensureSchema();
  const db = getSql();
  const rows = await db.query<UserRecord>(
    `SELECT id, username, password_hash, ik_25519_sign_pub, ik_25519_dh_pub,
            ik_p256_sign_pub, ik_p256_dh_pub, key_version, last_seen_at, created_at
     FROM users
     WHERE id = $1
     LIMIT 1`,
    [userId],
  );
  return rows[0] ?? null;
}

export async function insertOpkBatch(
  userId: string,
  suite: CipherSuiteId,
  items: readonly SuiteKeyBundleUpload['oneTimePrekeys'][number][],
): Promise<void> {
  if (items.length === 0) {
    return;
  }
  const db = getSql();
  const opkIds = items.map((item) => item.opkId);
  const opkPubs = items.map((item) => item.pubKey);
  await db.query(
    `INSERT INTO one_time_prekeys (user_id, cipher_suite, opk_id, opk_pub)
     SELECT $1::uuid, $2::varchar, u.opk_id, u.opk_pub
     FROM UNNEST($3::int[], $4::text[]) AS u(opk_id, opk_pub)
     ON CONFLICT (user_id, cipher_suite, opk_id) DO NOTHING`,
    [userId, suite, opkIds, opkPubs],
  );
}

export async function createUserWithBundles(params: {
  id: string;
  username: string;
  passwordHash: string;
  bundles: readonly SuiteKeyBundleUpload[];
}): Promise<UserRecord> {
  await ensureSchema();
  const db = getSql();
  const { c25519, p256 } = splitSuites(params.bundles);

  const inserted = await db.query<UserRecord>(
    `INSERT INTO users (
       id, username, password_hash,
       ik_25519_sign_pub, ik_25519_dh_pub, ik_p256_sign_pub, ik_p256_dh_pub
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING id, username, password_hash, ik_25519_sign_pub, ik_25519_dh_pub,
               ik_p256_sign_pub, ik_p256_dh_pub, key_version, last_seen_at, created_at`,
    [
      params.id,
      params.username.toLowerCase(),
      params.passwordHash,
      c25519.ikSignPub,
      c25519.ikDhPub,
      p256.ikSignPub,
      p256.ikDhPub,
    ],
  );

  for (const bundle of [c25519, p256]) {
    await db.query(
      `INSERT INTO signed_prekeys (user_id, cipher_suite, spk_id, spk_pub, spk_sig)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (user_id, cipher_suite) DO UPDATE SET
         spk_id = EXCLUDED.spk_id, spk_pub = EXCLUDED.spk_pub,
         spk_sig = EXCLUDED.spk_sig, updated_at = NOW()`,
      [params.id, bundle.cipherSuite, bundle.spkId, bundle.spkPub, bundle.spkSig],
    );
    await insertOpkBatch(params.id, bundle.cipherSuite, bundle.oneTimePrekeys);
  }
  return inserted[0];
}

export async function resetUserDeviceKeys(
  userId: string,
  bundles: readonly SuiteKeyBundleUpload[],
): Promise<number> {
  await ensureSchema();
  const db = getSql();
  const { c25519, p256 } = splitSuites(bundles);

  const rows = await db.query<{ key_version: number }>(
    `UPDATE users
     SET ik_25519_sign_pub = $2,
         ik_25519_dh_pub = $3,
         ik_p256_sign_pub = $4,
         ik_p256_dh_pub = $5,
         key_version = key_version + 1,
         last_seen_at = NOW()
     WHERE id = $1
     RETURNING key_version`,
    [userId, c25519.ikSignPub, c25519.ikDhPub, p256.ikSignPub, p256.ikDhPub],
  );

  await db.query(`DELETE FROM one_time_prekeys WHERE user_id = $1`, [userId]);
  for (const bundle of [c25519, p256]) {
    await db.query(
      `INSERT INTO signed_prekeys (user_id, cipher_suite, spk_id, spk_pub, spk_sig)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (user_id, cipher_suite) DO UPDATE SET
         spk_id = EXCLUDED.spk_id, spk_pub = EXCLUDED.spk_pub,
         spk_sig = EXCLUDED.spk_sig, updated_at = NOW()`,
      [userId, bundle.cipherSuite, bundle.spkId, bundle.spkPub, bundle.spkSig],
    );
    await insertOpkBatch(userId, bundle.cipherSuite, bundle.oneTimePrekeys);
  }
  return Number(rows[0]?.key_version ?? 1);
}

export async function touchUserLastSeen(userId: string): Promise<void> {
  await ensureSchema();
  await getSql().query(`UPDATE users SET last_seen_at = NOW() WHERE id = $1`, [userId]);
}

export async function getRemainingOpkCounts(
  userId: string,
): Promise<Record<CipherSuiteId, number>> {
  await ensureSchema();
  const rows = await getSql().query<{ cipher_suite: CipherSuiteId; total: string }>(
    `SELECT cipher_suite, COUNT(*)::text AS total
     FROM one_time_prekeys
     WHERE user_id = $1 AND consumed = FALSE
     GROUP BY cipher_suite`,
    [userId],
  );
  const counts: Record<CipherSuiteId, number> = {
    'ECC-25519-CHACHA-v1': 0,
    'ECC-P256-AESGCM-v1': 0,
  };
  for (const row of rows) {
    counts[row.cipher_suite] = Number(row.total);
  }
  return counts;
}

export async function listDirectoryUsers(
  excludeUserId: string,
  searchPrefix: string,
  limit = 50,
): Promise<DirectoryUserItem[]> {
  await ensureSchema();
  const safeLimit = Math.min(Math.max(1, limit), 100);
  const rows = await getSql().query<{
    id: string;
    username: string;
    ik_25519_sign_pub: string;
    ik_p256_sign_pub: string;
    key_version: number;
    online: boolean;
    last_seen_at: string;
  }>(
    `SELECT id, username, ik_25519_sign_pub, ik_p256_sign_pub, key_version,
            (NOW() - last_seen_at < INTERVAL '45 seconds') AS online,
            last_seen_at
     FROM users
     WHERE id <> $1::uuid AND ($2::text = '' OR username ILIKE $2::text || '%')
     ORDER BY online DESC, last_seen_at DESC
     LIMIT $3::int`,
    [excludeUserId, searchPrefix.trim().toLowerCase(), safeLimit],
  );
  return rows.map((r) => ({
    id: r.id,
    username: r.username,
    ik25519SignPub: r.ik_25519_sign_pub,
    ikP256SignPub: r.ik_p256_sign_pub,
    keyVersion: Number(r.key_version),
    online: Boolean(r.online),
    lastSeenAt: r.last_seen_at,
  }));
}

export async function fetchPeerPrekeyBundleWithAtomicPop(
  targetUserId: string,
  suite: CipherSuiteId,
): Promise<{
  userId: string;
  username: string;
  cipherSuite: CipherSuiteId;
  keyVersion: number;
  ikSignPub: string;
  ikDhPub: string;
  spkId: number;
  spkPub: string;
  spkSig: string;
  opk: { opkId: number; pubKey: string } | null;
} | null> {
  await ensureSchema();
  const db = getSql();
  const bundleRows = await db.query<{
    id: string;
    username: string;
    key_version: number;
    ik_25519_sign_pub: string;
    ik_25519_dh_pub: string;
    ik_p256_sign_pub: string;
    ik_p256_dh_pub: string;
    spk_id: number;
    spk_pub: string;
    spk_sig: string;
  }>(
    `SELECT u.id, u.username, u.key_version,
            u.ik_25519_sign_pub, u.ik_25519_dh_pub,
            u.ik_p256_sign_pub, u.ik_p256_dh_pub,
            s.spk_id, s.spk_pub, s.spk_sig
     FROM users u
     INNER JOIN signed_prekeys s
       ON s.user_id = u.id AND s.cipher_suite = $2
     WHERE u.id = $1
     LIMIT 1`,
    [targetUserId, suite],
  );

  const row = bundleRows[0];
  if (!row) {
    return null;
  }

  const popped = await db.query<{ opk_id: number; opk_pub: string }>(
    `UPDATE one_time_prekeys
     SET consumed = TRUE, consumed_at = NOW()
     WHERE id = (
       SELECT id FROM one_time_prekeys
       WHERE user_id = $1 AND cipher_suite = $2 AND consumed = FALSE
       ORDER BY opk_id ASC
       LIMIT 1
       FOR UPDATE SKIP LOCKED
     )
     RETURNING opk_id, opk_pub`,
    [targetUserId, suite],
  );

  const is25519 = suite === 'ECC-25519-CHACHA-v1';
  return {
    userId: row.id,
    username: row.username,
    cipherSuite: suite,
    keyVersion: Number(row.key_version),
    ikSignPub: is25519 ? row.ik_25519_sign_pub : row.ik_p256_sign_pub,
    ikDhPub: is25519 ? row.ik_25519_dh_pub : row.ik_p256_dh_pub,
    spkId: Number(row.spk_id),
    spkPub: row.spk_pub,
    spkSig: row.spk_sig,
    opk: popped[0] ? { opkId: Number(popped[0].opk_id), pubKey: popped[0].opk_pub } : null,
  };
}

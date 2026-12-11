import {
  generateMasterWrappingKey,
  rebuildCurve25519Keys,
  splitCurve25519Keys,
  type StoredDeviceKeyRecord,
  unwrapCurve25519Secrets,
  wrapCurve25519Secrets,
} from '@/lib/crypto/keystore-wrap';
import type {
  DecryptedMessageItem,
  DeviceKeyBundle,
  TelemetryRecord,
} from '@/lib/crypto/types';

export {
  generateMasterWrappingKey,
  unwrapCurve25519Secrets,
  wrapCurve25519Secrets,
  type Curve25519SecretPayload,
  type WrappedCurve25519Payload,
} from '@/lib/crypto/keystore-wrap';

const DB_NAME = 'ecc_e2ee_keystore_v1';
const DB_VERSION = 2;
const STORE_KEYS = 'device_keys';
const STORE_PEERS = 'peer_identities';
const STORE_MESSAGES = 'decrypted_messages';
const STORE_TELEMETRY = 'telemetry_logs';
const STORE_WRAPPING_KEYS = 'wrapping_keys';
const MASTER_WRAPPING_KEY_ID = 'master_wrap_v1';

export interface PinnedPeerIdentity {
  ownerUserId: string;
  peerId: string;
  ik25519SignPub: string;
  ikP256SignPub: string;
  keyVersion: number;
  updatedAt: string;
}

function openKeystoreDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS, { keyPath: 'userId' });
      }
      if (!db.objectStoreNames.contains(STORE_PEERS)) {
        db.createObjectStore(STORE_PEERS, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_MESSAGES)) {
        db.createObjectStore(STORE_MESSAGES, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_TELEMETRY)) {
        db.createObjectStore(STORE_TELEMETRY, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_WRAPPING_KEYS)) {
        db.createObjectStore(STORE_WRAPPING_KEYS, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed opening IndexedDB'));
  });
}

async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  if (typeof indexedDB === 'undefined') {
    return null;
  }
  const db = await openKeystoreDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

async function idbPut<T>(storeName: string, value: T): Promise<void> {
  if (typeof indexedDB === 'undefined') {
    return;
  }
  const db = await openKeystoreDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

let pendingMasterKeyPromise: Promise<CryptoKey> | null = null;

async function getOrCreateMasterWrappingKey(): Promise<CryptoKey> {
  if (pendingMasterKeyPromise) {
    return pendingMasterKeyPromise;
  }
  pendingMasterKeyPromise = (async () => {
    const existing = await idbGet<{ id: string; key: CryptoKey }>(
      STORE_WRAPPING_KEYS,
      MASTER_WRAPPING_KEY_ID,
    );
    if (existing?.key) {
      return existing.key;
    }
    const created = await generateMasterWrappingKey();
    await idbPut(STORE_WRAPPING_KEYS, { id: MASTER_WRAPPING_KEY_ID, key: created });
    return created;
  })().finally(() => {
    pendingMasterKeyPromise = null;
  });
  return pendingMasterKeyPromise;
}

export async function saveDeviceKeys(bundle: DeviceKeyBundle): Promise<void> {
  if (typeof indexedDB === 'undefined') {
    return;
  }
  const wrappingKey = await getOrCreateMasterWrappingKey();
  const { curve25519Public, secrets } = splitCurve25519Keys(bundle.curve25519);
  const wrappedCurve25519 = await wrapCurve25519Secrets(wrappingKey, bundle.userId, secrets);
  const record: StoredDeviceKeyRecord = {
    userId: bundle.userId,
    username: bundle.username,
    keyVersion: bundle.keyVersion,
    p256: bundle.p256,
    curve25519Public,
    wrappedCurve25519,
  };
  await idbPut(STORE_KEYS, record);
}

export async function loadDeviceKeys(userId: string): Promise<DeviceKeyBundle | null> {
  const raw = await idbGet<StoredDeviceKeyRecord | DeviceKeyBundle>(STORE_KEYS, userId);
  if (!raw) {
    return null;
  }
  if ('wrappedCurve25519' in raw && raw.wrappedCurve25519) {
    const wrappingKey = await getOrCreateMasterWrappingKey();
    const secrets = await unwrapCurve25519Secrets(wrappingKey, raw.userId, raw.wrappedCurve25519);
    return {
      userId: raw.userId,
      username: raw.username,
      keyVersion: raw.keyVersion,
      p256: raw.p256,
      curve25519: rebuildCurve25519Keys(raw.curve25519Public, secrets),
    };
  }
  if ('curve25519' in raw && raw.curve25519) {
    await saveDeviceKeys(raw);
    return raw;
  }
  return null;
}

export async function deleteConsumedOpkLocal(
  userId: string,
  suite: 'ECC-25519-CHACHA-v1' | 'ECC-P256-AESGCM-v1',
  opkId: number,
): Promise<void> {
  const bundle = await loadDeviceKeys(userId);
  if (!bundle) {
    return;
  }
  if (suite === 'ECC-25519-CHACHA-v1') {
    delete bundle.curve25519.opkPrivateById[opkId];
  } else {
    delete bundle.p256.opkPrivateById[opkId];
  }
  await saveDeviceKeys(bundle);
}

export async function getPinnedPeerIdentity(
  ownerUserId: string,
  peerId: string,
): Promise<PinnedPeerIdentity | null> {
  return idbGet<PinnedPeerIdentity>(STORE_PEERS, `${ownerUserId}:${peerId}`);
}

export async function savePinnedPeerIdentity(record: PinnedPeerIdentity): Promise<void> {
  await idbPut(STORE_PEERS, {
    id: `${record.ownerUserId}:${record.peerId}`,
    ...record,
  });
}

export async function loadCachedMessages(
  ownerUserId: string,
): Promise<DecryptedMessageItem[]> {
  const entry = await idbGet<{ id: string; items: DecryptedMessageItem[] }>(
    STORE_MESSAGES,
    ownerUserId,
  );
  return entry?.items ?? [];
}

export async function saveCachedMessages(
  ownerUserId: string,
  items: readonly DecryptedMessageItem[],
): Promise<void> {
  const trimmed = items.slice(-500);
  await idbPut(STORE_MESSAGES, { id: ownerUserId, items: trimmed });
}

export async function loadTelemetryRecords(ownerUserId: string): Promise<TelemetryRecord[]> {
  const entry = await idbGet<{ id: string; records: TelemetryRecord[] }>(
    STORE_TELEMETRY,
    ownerUserId,
  );
  return entry?.records ?? [];
}

export async function appendTelemetryRecord(
  ownerUserId: string,
  record: TelemetryRecord,
): Promise<TelemetryRecord[]> {
  const existing = await loadTelemetryRecords(ownerUserId);
  const updated = [...existing.slice(-499), record];
  await idbPut(STORE_TELEMETRY, { id: ownerUserId, records: updated });
  return updated;
}

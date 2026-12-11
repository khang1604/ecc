import type {
  DecryptedMessageItem,
  DeviceKeyBundle,
  TelemetryRecord,
} from '@/lib/crypto/types';

const DB_NAME = 'ecc_e2ee_keystore_v1';
const DB_VERSION = 1;
const STORE_KEYS = 'device_keys';
const STORE_PEERS = 'peer_identities';
const STORE_MESSAGES = 'decrypted_messages';
const STORE_TELEMETRY = 'telemetry_logs';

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

export async function saveDeviceKeys(bundle: DeviceKeyBundle): Promise<void> {
  await idbPut(STORE_KEYS, bundle);
}

export async function loadDeviceKeys(userId: string): Promise<DeviceKeyBundle | null> {
  return idbGet<DeviceKeyBundle>(STORE_KEYS, userId);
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

import type { PeerPrekeyBundle } from '@/lib/crypto/types';
import type {
  CipherSuiteId,
  SuiteKeyBundleUpload,
  WireMessageEnvelope,
  WireSuiteId,
} from '@/lib/protocol/schemas';

export interface AuthSessionUser {
  id: string;
  username: string;
  keyVersion: number;
  ik25519SignPub?: string;
  ikP256SignPub?: string;
}

export interface DirectoryUser {
  id: string;
  username: string;
  ik25519SignPub: string;
  ikP256SignPub: string;
  keyVersion: number;
  online: boolean;
  lastSeenAt: string;
}

export interface ServerMessageRecord {
  seq: number;
  id: string;
  sender_id: string;
  recipient_id: string;
  cipher_suite: WireSuiteId;
  envelope: WireMessageEnvelope;
  status: 'SENT' | 'DELIVERED';
  created_at: string;
  delivered_at: string | null;
}

export interface AuditDatabaseRecord {
  seq: number;
  id: string;
  senderId: string;
  recipientId: string;
  cipherSuite: WireSuiteId;
  status: 'SENT' | 'DELIVERED';
  createdAt: string;
  deliveredAt: string | null;
  envelope: WireMessageEnvelope;
}

type JSendEnvelope<T> =
  | { success: true; data: T; message: string }
  | { success: false; error: { code: string; message: string } };

async function requestJson<T>(url: string, init?: RequestInit): Promise<{ ok: true; data: T } | { ok: false; code: string }> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  const body = (await res.json()) as JSendEnvelope<T>;
  if (!res.ok || !body.success) {
    return { ok: false, code: body.success ? 'REQUEST_FAILED' : body.error.code };
  }
  return { ok: true, data: body.data };
}

export function apiFetchMe() {
  return requestJson<{ user: AuthSessionUser; opkCounts: Record<CipherSuiteId, number> }>('/api/v1/auth/me');
}

export function apiRegister(username: string, password: string, bundles: SuiteKeyBundleUpload[]) {
  return requestJson<{ user: AuthSessionUser }>('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify({ username, password, bundles }),
  });
}

export function apiLogin(username: string, password: string) {
  return requestJson<{ user: AuthSessionUser }>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
}

export function apiLogout() {
  return requestJson<{ loggedOut: boolean }>('/api/v1/auth/logout', { method: 'POST' });
}

export function apiResetDeviceKeys(bundles: SuiteKeyBundleUpload[]) {
  return requestJson<{ keyVersion: number }>('/api/v1/keys/reset', {
    method: 'POST',
    body: JSON.stringify({ bundles }),
  });
}

export function apiUploadPrekeys(
  cipherSuite: CipherSuiteId,
  oneTimePrekeys: SuiteKeyBundleUpload['oneTimePrekeys'],
) {
  return requestJson<{ inserted: number }>('/api/v1/keys/prekeys', {
    method: 'POST',
    body: JSON.stringify({ cipherSuite, oneTimePrekeys }),
  });
}

export function apiListUsers(query: string, signal?: AbortSignal) {
  const params = new URLSearchParams({ q: query, limit: '50' });
  return requestJson<{ users: DirectoryUser[] }>(`/api/v1/users?${params.toString()}`, { signal });
}

export function apiFetchPeerPrekeyBundle(userId: string, suite: CipherSuiteId) {
  const params = new URLSearchParams({ suite });
  return requestJson<{ bundle: PeerPrekeyBundle }>(
    `/api/v1/users/${encodeURIComponent(userId)}/prekey-bundle?${params.toString()}`,
  );
}

export function apiSendEncryptedMessage(envelope: WireMessageEnvelope) {
  return requestJson<{ seq: number; id: string; status: 'SENT' | 'DELIVERED'; createdAt: string }>(
    '/api/v1/messages',
    {
      method: 'POST',
      body: JSON.stringify(envelope),
    },
  );
}

export function apiListMessages(afterSeq: number) {
  const params = new URLSearchParams({ afterSeq: String(afterSeq), limit: '100' });
  return requestJson<{ messages: ServerMessageRecord[] }>(`/api/v1/messages?${params.toString()}`);
}

export function apiAckMessages(messageIds: string[]) {
  return requestJson<{ acknowledgedIds: string[] }>('/api/v1/messages/ack', {
    method: 'POST',
    body: JSON.stringify({ messageIds }),
  });
}

export function apiFetchMessageAudit(messageId: string, signal?: AbortSignal) {
  const params = new URLSearchParams({ messageId });
  return requestJson<{ record: AuditDatabaseRecord }>(
    `/api/v1/messages/audit?${params.toString()}`,
    { signal },
  );
}

export function apiRecallMessage(messageId: string) {
  const params = new URLSearchParams({ messageId });
  return requestJson<{ deletedCount: number; messageId: string }>(
    `/api/v1/messages?${params.toString()}`,
    { method: 'DELETE' },
  );
}

export function apiClearConversation(peerId: string) {
  const params = new URLSearchParams({ peerId });
  return requestJson<{ deletedCount: number; peerId: string }>(
    `/api/v1/messages?${params.toString()}`,
    { method: 'DELETE' },
  );
}

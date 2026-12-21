'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  apiClearConversation,
  apiFetchMe,
  apiFetchPeerPrekeyBundle,
  apiListMessages,
  apiListUsers,
  apiLogout,
  apiRecallMessage,
  apiResetDeviceKeys,
  apiSendEncryptedMessage,
  type AuthSessionUser,
  type DirectoryUser,
  type ServerMessageRecord,
} from '@/features/chat/api-client';
import {
  decryptServerBatch,
  detectDirectoryKeyChanges,
  refillLowOpks,
} from '@/features/chat/message-sync';
import { getCurveDisplayLabel, mapErrorCodeToNaturalVietnamese } from '@/features/shared/helpers';
import { generateDualSuiteRegistrationBundles } from '@/lib/crypto/keygen';
import {
  appendTelemetryRecord,
  loadCachedMessages,
  loadDeviceKeys,
  loadTelemetryRecords,
  saveCachedMessages,
  saveDeviceKeys,
  savePinnedPeerIdentity,
} from '@/lib/crypto/keystore';
import { encryptMessageEnvelope, ReplayGuard } from '@/lib/crypto/protocol';
import { buildTelemetryCsv, buildTelemetryJson, triggerFileDownload } from '@/lib/crypto/telemetry';
import type { DecryptedMessageItem, DeviceKeyBundle, TelemetryRecord } from '@/lib/crypto/types';
import {
  PLAINTEXT_DEMO_SUITE,
  type CipherSuiteId,
  type PlaintextDemoEnvelope,
} from '@/lib/protocol/schemas';

export function useChatController() {
  const [booting, setBooting] = useState(true);
  const [sessionUser, setSessionUser] = useState<AuthSessionUser | null>(null);
  const [pendingKeySetupUser, setPendingKeySetupUser] = useState<AuthSessionUser | null>(null);
  const [deviceKeys, setDeviceKeys] = useState<DeviceKeyBundle | null>(null);

  const [users, setUsers] = useState<DirectoryUser[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [activePeerId, setActivePeerId] = useState<string | null>(null);
  const [activeSuite, setActiveSuite] = useState<CipherSuiteId>('ECC-25519-CHACHA-v1');
  const [encryptionEnabled, setEncryptionEnabled] = useState(true);

  const [messages, setMessages] = useState<DecryptedMessageItem[]>([]);
  const [telemetry, setTelemetry] = useState<TelemetryRecord[]>([]);
  const [unreadByPeer, setUnreadByPeer] = useState<Record<string, number>>({});
  const [keyChangedPeers, setKeyChangedPeers] = useState<Record<string, boolean>>({});
  const [blockedTamperByPeer, setBlockedTamperByPeer] = useState<Record<string, number>>({});
  const [sendError, setSendError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);

  const replayGuardRef = useRef<ReplayGuard>(new ReplayGuard());
  const lastSeqRef = useRef<number>(0);
  const deviceKeysRef = useRef<DeviceKeyBundle | null>(null);
  const activePeerIdRef = useRef<string | null>(null);
  deviceKeysRef.current = deviceKeys;
  activePeerIdRef.current = activePeerId;

  const processIncomingRecords = useCallback(async (records: ServerMessageRecord[]) => {
    const keys = deviceKeysRef.current;
    if (!keys || records.length === 0) {
      return;
    }
    const result = await decryptServerBatch({
      records,
      keys,
      replayGuard: replayGuardRef.current,
      activePeerId: activePeerIdRef.current,
    });
    if (result.maxSeq > lastSeqRef.current) {
      lastSeqRef.current = result.maxSeq;
    }
    if (Object.keys(result.flaggedKeyPeers).length > 0) {
      setKeyChangedPeers((prev) => ({ ...prev, ...result.flaggedKeyPeers }));
    }
    if (Object.keys(result.blockedTamperByPeer).length > 0) {
      setBlockedTamperByPeer((prev) => {
        const next = { ...prev };
        for (const [pid, count] of Object.entries(result.blockedTamperByPeer)) {
          next[pid] = (next[pid] ?? 0) + count;
        }
        return next;
      });
    }
    if (result.latestTelemetry) {
      setTelemetry(result.latestTelemetry);
    }
    if (Object.keys(result.unreadIncrements).length > 0) {
      setUnreadByPeer((prev) => {
        const next = { ...prev };
        for (const [pid, inc] of Object.entries(result.unreadIncrements)) {
          next[pid] = (next[pid] ?? 0) + inc;
        }
        return next;
      });
    }
    if (result.items.length > 0) {
      setMessages((prev) => {
        const next = [...prev];
        for (const incoming of result.items) {
          const existingIndex = next.findIndex((m) => m.msgId === incoming.msgId);
          if (existingIndex >= 0) {
            next[existingIndex] = incoming;
          } else {
            next.push(incoming);
          }
        }
        void saveCachedMessages(keys.userId, next);
        return next;
      });
    }
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const me = await apiFetchMe();
        if (!active || !me.ok) {
          return;
        }
        const localKeys = await loadDeviceKeys(me.data.user.id);
        if (!active) {
          return;
        }
        if (!localKeys) {
          setPendingKeySetupUser(me.data.user);
          return;
        }
        setSessionUser(me.data.user);
        setDeviceKeys(localKeys);
        void refillLowOpks(localKeys, me.data.opkCounts);
      } finally {
        if (active) {
          setBooting(false);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!sessionUser || !deviceKeys) {
      return;
    }
    let cancelled = false;
    replayGuardRef.current = new ReplayGuard();

    void (async () => {
      const [cached, storedLogs] = await Promise.all([
        loadCachedMessages(deviceKeys.userId),
        loadTelemetryRecords(deviceKeys.userId),
      ]);
      if (cancelled) {
        return;
      }
      for (const item of cached) {
        try {
          replayGuardRef.current.assertFresh(item.msgId);
        } catch {
          // Deduplicate cached ids
        }
        if (item.seq > lastSeqRef.current) {
          lastSeqRef.current = item.seq;
        }
      }
      setMessages(cached);
      setTelemetry(storedLogs);

      const backlog = await apiListMessages(lastSeqRef.current);
      if (!cancelled && backlog.ok) {
        await processIncomingRecords(backlog.data.messages);
      }
    })();

    const source = new EventSource(`/api/v1/messages/stream?afterSeq=${lastSeqRef.current}`);
    source.addEventListener('message', (evt) => {
      try {
        const record = JSON.parse((evt as MessageEvent<string>).data) as ServerMessageRecord;
        void processIncomingRecords([record]);
      } catch {
        // Ignore malformed SSE payload
      }
    });
    source.addEventListener('ack', (evt) => {
      try {
        const payload = JSON.parse((evt as MessageEvent<string>).data) as { messageIds: string[] };
        const ackSet = new Set(payload.messageIds);
        setMessages((prev) => {
          const updated = prev.map((m) =>
            m.mine && ackSet.has(m.msgId) ? { ...m, status: 'DELIVERED' as const } : m,
          );
          void saveCachedMessages(deviceKeys.userId, updated);
          return updated;
        });
      } catch {
        // Ignore malformed ACK payload
      }
    });
    source.addEventListener('sync', (evt) => {
      try {
        const payload = JSON.parse((evt as MessageEvent<string>).data) as { activeIds: string[] };
        const activeSet = new Set(payload.activeIds);
        setMessages((prev) => {
          const filtered = prev.filter((m) => activeSet.has(m.msgId));
          if (filtered.length === prev.length) {
            return prev;
          }
          void saveCachedMessages(deviceKeys.userId, filtered);
          return filtered;
        });
      } catch {
        // Ignore malformed sync payload
      }
    });

    return () => {
      cancelled = true;
      source.close();
    };
  }, [sessionUser, deviceKeys, processIncomingRecords]);

  useEffect(() => {
    if (!sessionUser || !deviceKeys) {
      return;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      void (async () => {
        try {
          const res = await apiListUsers(searchQuery, controller.signal);
          if (res.ok) {
            setUsers(res.data.users);
            const flagged = await detectDirectoryKeyChanges(sessionUser.id, res.data.users);
            if (Object.keys(flagged).length > 0) {
              setKeyChangedPeers((prev) => ({ ...prev, ...flagged }));
            }
          }
        } catch {
          // Ignore abort on unmount or query change
        }
      })();
    }, 200);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [sessionUser, deviceKeys, searchQuery]);

  const handleAuthenticated = useCallback((user: AuthSessionUser, keys: DeviceKeyBundle) => {
    setPendingKeySetupUser(null);
    setSessionUser(user);
    setDeviceKeys(keys);
  }, []);

  const handleSelectPeer = useCallback((peer: DirectoryUser) => {
    setActivePeerId(peer.id);
    setUnreadByPeer((prev) => ({ ...prev, [peer.id]: 0 }));
    setSendError(null);
  }, []);

  const handleAckKeyChange = useCallback(
    async (peer: DirectoryUser) => {
      if (!sessionUser) {
        return;
      }
      await savePinnedPeerIdentity({
        ownerUserId: sessionUser.id,
        peerId: peer.id,
        ik25519SignPub: peer.ik25519SignPub,
        ikP256SignPub: peer.ikP256SignPub,
        keyVersion: peer.keyVersion,
        updatedAt: new Date().toISOString(),
      });
      setKeyChangedPeers((prev) => ({ ...prev, [peer.id]: false }));
    },
    [sessionUser],
  );

  const handleDismissTamperAlert = useCallback((peerId: string) => {
    setBlockedTamperByPeer((prev) => ({ ...prev, [peerId]: 0 }));
  }, []);

  const handleRecallMessage = useCallback(
    async (msgId: string) => {
      if (!deviceKeys) {
        return;
      }
      const res = await apiRecallMessage(msgId);
      if (res.ok) {
        setMessages((prev) => {
          const next = prev.filter((m) => m.msgId !== msgId);
          void saveCachedMessages(deviceKeys.userId, next);
          return next;
        });
      }
    },
    [deviceKeys],
  );

  const handleClearConversation = useCallback(async () => {
    if (!deviceKeys || !activePeerId) {
      return;
    }
    const res = await apiClearConversation(activePeerId);
    if (res.ok) {
      setMessages((prev) => {
        const next = prev.filter((m) => m.peerId !== activePeerId);
        void saveCachedMessages(deviceKeys.userId, next);
        return next;
      });
      setBlockedTamperByPeer((prev) => ({ ...prev, [activePeerId]: 0 }));
    }
  }, [deviceKeys, activePeerId]);

  const handleSendMessage = useCallback(
    async (plaintext: string): Promise<string | null> => {
      if (!deviceKeys || !activePeerId) {
        return null;
      }
      setSending(true);
      setSendError(null);
      try {
        if (!encryptionEnabled) {
          const plainEnvelope: PlaintextDemoEnvelope = {
            v: 1,
            suite: PLAINTEXT_DEMO_SUITE,
            msgId: crypto.randomUUID(),
            senderId: deviceKeys.userId,
            recipientId: activePeerId,
            plaintext,
            sentAt: new Date().toISOString(),
          };
          const sendRes = await apiSendEncryptedMessage(plainEnvelope);
          if (!sendRes.ok) {
            setSendError(mapErrorCodeToNaturalVietnamese(sendRes.code));
            return null;
          }
          const item: DecryptedMessageItem = {
            msgId: plainEnvelope.msgId,
            seq: sendRes.data.seq,
            peerId: activePeerId,
            mine: true,
            suite: PLAINTEXT_DEMO_SUITE,
            text: plaintext,
            sentAt: plainEnvelope.sentAt,
            status: sendRes.data.status,
            metrics: { ecdhMs: 0, aeadMs: 0, signatureMs: 0, totalMs: 0 },
            envelope: plainEnvelope,
          };
          setMessages((prev) => {
            const merged = [...prev, item];
            void saveCachedMessages(deviceKeys.userId, merged);
            return merged;
          });
          return item.msgId;
        }

        const bundleRes = await apiFetchPeerPrekeyBundle(activePeerId, activeSuite);
        if (!bundleRes.ok) {
          setSendError(mapErrorCodeToNaturalVietnamese(bundleRes.code));
          return null;
        }
        const encrypted = await encryptMessageEnvelope({
          senderKeys: deviceKeys,
          peerBundle: bundleRes.data.bundle,
          plaintext,
        });
        const sendRes = await apiSendEncryptedMessage(encrypted.envelope);
        if (!sendRes.ok) {
          setSendError(mapErrorCodeToNaturalVietnamese(sendRes.code));
          return null;
        }

        const item: DecryptedMessageItem = {
          msgId: encrypted.envelope.msgId,
          seq: sendRes.data.seq,
          peerId: activePeerId,
          mine: true,
          suite: activeSuite,
          text: plaintext,
          sentAt: encrypted.envelope.sentAt,
          status: sendRes.data.status,
          metrics: encrypted.metrics,
          envelope: encrypted.envelope,
        };
        setMessages((prev) => {
          const merged = [...prev, item];
          void saveCachedMessages(deviceKeys.userId, merged);
          return merged;
        });

        const nextTelemetry = await appendTelemetryRecord(deviceKeys.userId, {
          timestamp: new Date().toISOString(),
          msgId: item.msgId,
          direction: 'send',
          suite: activeSuite,
          curveLabel: getCurveDisplayLabel(activeSuite),
          plaintextBytes: new TextEncoder().encode(plaintext).byteLength,
          ciphertextBytes: encrypted.envelope.ciphertext.length,
          ...encrypted.metrics,
        });
        setTelemetry(nextTelemetry);
        return item.msgId;
      } catch {
        setSendError(mapErrorCodeToNaturalVietnamese());
        return null;
      } finally {
        setSending(false);
      }
    },
    [deviceKeys, activePeerId, activeSuite, encryptionEnabled],
  );

  const handleResetKeys = useCallback(async () => {
    if (!sessionUser) {
      return;
    }
    const gen = await generateDualSuiteRegistrationBundles(sessionUser.username, 25, false);
    const res = await apiResetDeviceKeys(gen.uploadBundles);
    if (res.ok) {
      const nextBundle: DeviceKeyBundle = {
        userId: sessionUser.id,
        username: sessionUser.username,
        keyVersion: res.data.keyVersion,
        curve25519: gen.curve25519,
        p256: gen.p256,
      };
      await saveDeviceKeys(nextBundle);
      setDeviceKeys(nextBundle);
    }
  }, [sessionUser]);

  const handleLogout = useCallback(async () => {
    await apiLogout();
    setSessionUser(null);
    setPendingKeySetupUser(null);
    setDeviceKeys(null);
    setUsers([]);
    setMessages([]);
    setActivePeerId(null);
  }, []);

  const handleExportCsv = useCallback(() => {
    triggerFileDownload('ecc-e2ee-telemetry.csv', buildTelemetryCsv(telemetry), 'text/csv;charset=utf-8');
  }, [telemetry]);

  const handleExportJson = useCallback(() => {
    triggerFileDownload(
      'ecc-e2ee-telemetry.json',
      buildTelemetryJson(telemetry),
      'application/json;charset=utf-8',
    );
  }, [telemetry]);

  const activePeer = useMemo(
    () => users.find((u) => u.id === activePeerId) ?? null,
    [users, activePeerId],
  );
  const activeMessages = useMemo(
    () => (activePeerId ? messages.filter((m) => m.peerId === activePeerId) : []),
    [messages, activePeerId],
  );
  const lastMessageByPeer = useMemo(() => {
    const map: Record<string, DecryptedMessageItem | undefined> = {};
    for (const msg of messages) {
      map[msg.peerId] = msg;
    }
    return map;
  }, [messages]);

  return {
    booting,
    sessionUser,
    pendingKeySetupUser,
    deviceKeys,
    users,
    searchQuery,
    setSearchQuery,
    activePeer,
    activePeerId,
    activeSuite,
    setActiveSuite,
    encryptionEnabled,
    setEncryptionEnabled,
    activeMessages,
    lastMessageByPeer,
    unreadByPeer,
    keyChangedPeers,
    blockedTamperByPeer,
    telemetry,
    sendError,
    sending,
    handleAuthenticated,
    handleSelectPeer,
    handleClearActivePeer: () => setActivePeerId(null),
    handleAckKeyChange,
    handleDismissTamperAlert,
    handleRecallMessage,
    handleClearConversation,
    handleSendMessage,
    handleResetKeys,
    handleLogout,
    handleExportCsv,
    handleExportJson,
  };
}

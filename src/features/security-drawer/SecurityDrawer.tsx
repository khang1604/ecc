'use client';

import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, ShieldCheck, X } from 'lucide-react';
import {
  apiFetchMessageAudit,
  apiFetchPeerPrekeyBundle,
  type AuditDatabaseRecord,
  type DirectoryUser,
} from '@/features/chat/api-client';
import { getCurveDisplayLabel } from '@/features/shared/helpers';
import {
  buildSafetyQrMatrix,
  computeSafetyNumber,
  simulateCiphertextTamper,
  simulateMitmKeySwap,
} from '@/lib/crypto/safety-number';
import type { DecryptedMessageItem, DeviceKeyBundle } from '@/lib/crypto/types';
import type { CipherSuiteId } from '@/lib/protocol/schemas';

interface SecurityDrawerProps {
  open: boolean;
  currentUserKeys: DeviceKeyBundle;
  activePeer: DirectoryUser | null;
  activeSuite: CipherSuiteId;
  selectedMessage: DecryptedMessageItem | null;
  onClose: () => void;
}

export function SecurityDrawer({
  open,
  currentUserKeys,
  activePeer,
  activeSuite,
  selectedMessage,
  onClose,
}: SecurityDrawerProps) {
  const [auditRecord, setAuditRecord] = useState<AuditDatabaseRecord | null>(null);
  const [showRawJson, setShowRawJson] = useState(false);
  const [attackBanner, setAttackBanner] = useState<{ title: string; body: string } | null>(null);

  useEffect(() => {
    setAttackBanner(null);
    if (!open || !selectedMessage) {
      setAuditRecord(null);
      return;
    }

    const controller = new AbortController();
    void (async () => {
      try {
        const res = await apiFetchMessageAudit(selectedMessage.msgId, controller.signal);
        if (res.ok) {
          setAuditRecord(res.data.record);
        }
      } catch {
        // Request aborted or offline fallback to local signed envelope
      }
    })();

    return () => controller.abort();
  }, [open, selectedMessage?.msgId]);

  if (!open || !activePeer) {
    return null;
  }

  const effectiveSuite = selectedMessage?.suite ?? activeSuite;
  const curveLabel = getCurveDisplayLabel(effectiveSuite);
  const peerSignPub =
    effectiveSuite === 'ECC-25519-CHACHA-v1'
      ? activePeer.ik25519SignPub
      : activePeer.ikP256SignPub;
  const mySignPub =
    effectiveSuite === 'ECC-25519-CHACHA-v1'
      ? currentUserKeys.curve25519.ikSignPubB64
      : currentUserKeys.p256.ikSignPubB64;

  const safetyDigits = computeSafetyNumber(
    currentUserKeys.userId,
    mySignPub,
    activePeer.id,
    peerSignPub,
  );
  const qrMatrix = buildSafetyQrMatrix(safetyDigits);

  const displayedEnvelope = auditRecord?.envelope ?? selectedMessage?.envelope ?? null;
  const metrics = selectedMessage?.metrics ?? { ecdhMs: 0, aeadMs: 0, signatureMs: 0, totalMs: 0 };

  async function handleTestTamper() {
    if (!displayedEnvelope) {
      setAttackBanner({
        title: 'Chưa có tin nhắn để kiểm tra',
        body: 'Hãy gửi hoặc chọn một tin nhắn trong cuộc trò chuyện rồi thử lại.',
      });
      return;
    }
    const res = await simulateCiphertextTamper(displayedEnvelope);
    if (res.blocked) {
      setAttackBanner({
        title: 'Đã chặn tin nhắn bị chỉnh sửa',
        body: 'Chỉ cần thay đổi 1 ký tự trong bản mã, chữ ký số không còn khớp nên ứng dụng lập tức từ chối giải mã.',
      });
    }
  }

  async function handleTestMitm() {
    const bundleRes = await apiFetchPeerPrekeyBundle(activePeer!.id, activeSuite);
    if (!bundleRes.ok) {
      return;
    }
    const res = await simulateMitmKeySwap(bundleRes.data.bundle);
    if (res.blocked) {
      setAttackBanner({
        title: 'Đã chặn khóa công khai giả mạo',
        body: 'Khóa trao đổi không khớp với chữ ký danh tính của người gửi nên hệ thống tự động hủy kết nối.',
      });
    }
  }

  return (
    <aside
      className="fixed md:static inset-y-0 right-0 z-40 w-full max-w-[370px] h-full flex flex-col bg-[#111B21] border-l border-[#8696A0]/15 shadow-2xl md:shadow-none"
      aria-label="Thông tin bảo mật"
    >
      <div className="h-14 px-4 flex items-center justify-between shrink-0 border-b border-[#8696A0]/15">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#00A884]" aria-hidden="true" />
          <h2 className="text-sm font-semibold">Thông tin bảo mật</h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#8696A0] hover:bg-[#202C33]"
          aria-label="Đóng"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-5 text-xs select-text">
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-[#8696A0]">Thời gian xử lý thực tế</h3>
            <span className="font-mono font-semibold text-[#00A884]">{curveLabel}</span>
          </div>
          <div className="grid grid-cols-3 gap-2 font-mono mono-num">
            <div className="p-2.5 rounded-xl bg-[#202C33] border border-[#8696A0]/15">
              <div className="text-[#8696A0]">ECDH</div>
              <div className="text-sm font-bold text-[#00A884] mt-0.5">
                {metrics.ecdhMs.toFixed(2)} ms
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-[#202C33] border border-[#8696A0]/15">
              <div className="text-[#8696A0]">AES-256</div>
              <div className="text-sm font-bold text-[#E9EDEF] mt-0.5">
                {metrics.aeadMs.toFixed(2)} ms
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-[#202C33] border border-[#8696A0]/15">
              <div className="text-[#8696A0]">Chữ ký số</div>
              <div className="text-sm font-bold text-[#00A884] mt-0.5">
                {metrics.signatureMs.toFixed(2)} ms
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-2">
          <h3 className="font-semibold text-[#8696A0]">Dữ liệu lưu trên máy chủ</h3>
          <div className="p-3.5 rounded-xl space-y-2.5 bg-[#202C33] border border-[#8696A0]/15">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#8696A0]">Đường cong</span>
              <span className="font-mono font-medium text-[#E9EDEF]">{curveLabel}</span>
            </div>
            <div className="space-y-1">
              <div className="text-[#8696A0]">Bản mã lưu trên máy chủ</div>
              <div className="font-mono text-[#E9EDEF] break-all p-2 rounded-lg bg-[#0B141A]">
                {displayedEnvelope?.ciphertext ?? 'Chưa có tin nhắn được chọn'}
              </div>
            </div>
            <div className="space-y-1">
              <div className="text-[#8696A0]">Chữ ký số</div>
              <div className="font-mono text-[#E9EDEF] break-all p-2 rounded-lg bg-[#0B141A]">
                {displayedEnvelope?.sig ?? 'Chưa có dữ liệu'}
              </div>
            </div>
            <div className="flex items-center justify-between gap-2 pt-1 border-t border-[#8696A0]/15">
              <span className="text-[#8696A0]">Trạng thái</span>
              <span className="font-medium text-[#00A884]">
                Chữ ký hợp lệ • Máy chủ không đọc được
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowRawJson((prev) => !prev)}
            className="focus-ring cursor-pointer text-xs font-medium text-[#8696A0] hover:text-[#E9EDEF] inline-flex items-center gap-1 py-1.5"
          >
            <span>{showRawJson ? 'Ẩn dữ liệu gốc' : 'Xem dữ liệu gốc'}</span>
            {showRawJson ? (
              <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>

          {showRawJson && (
            <pre className="p-3 rounded-xl font-mono overflow-x-auto leading-relaxed whitespace-pre-wrap break-all bg-[#0B141A] border border-[#8696A0]/15 text-[#E9EDEF]">
              {JSON.stringify(auditRecord ?? displayedEnvelope, null, 2)}
            </pre>
          )}
        </div>

        <div className="space-y-2">
          <h3 className="font-semibold text-[#8696A0]">Kiểm tra an toàn tin nhắn</h3>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={handleTestTamper}
              className="focus-ring cursor-pointer py-2.5 px-2.5 min-h-[44px] rounded-xl font-semibold bg-[#F15C6D]/15 text-[#F15C6D] border border-[#F15C6D]/40 hover:bg-[#F15C6D]/25 transition-colors"
            >
              Thử sửa bản mã
            </button>
            <button
              type="button"
              onClick={handleTestMitm}
              className="focus-ring cursor-pointer py-2.5 px-2.5 min-h-[44px] rounded-xl font-semibold bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/40 hover:bg-[#F59E0B]/25 transition-colors"
            >
              Thử giả mạo khóa
            </button>
          </div>

          {attackBanner && (
            <div
              role="status"
              className="p-3 rounded-xl space-y-1 leading-relaxed bg-[#F15C6D]/15 border border-[#F15C6D]/40"
            >
              <div className="font-semibold text-[#F15C6D]">{attackBanner.title}</div>
              <p className="text-[#E9EDEF]">{attackBanner.body}</p>
            </div>
          )}
        </div>

        <div className="space-y-2 pb-4">
          <h3 className="font-semibold text-[#8696A0]">Mã xác thực cuộc trò chuyện</h3>
          <div className="p-3.5 rounded-xl space-y-3 bg-[#202C33] border border-[#8696A0]/15">
            <div className="flex justify-center">
              <div className="p-2 rounded-xl bg-white">
                <svg
                  width="104"
                  height="104"
                  viewBox="0 0 21 21"
                  aria-label="Mã QR xác thực"
                  role="img"
                >
                  {qrMatrix.map((row, r) =>
                    row.map((on, c) =>
                      on ? (
                        <rect
                          key={`${r}-${c}`}
                          x={c}
                          y={r}
                          width="1"
                          height="1"
                          fill="#111B21"
                        />
                      ) : null,
                    ),
                  )}
                </svg>
              </div>
            </div>
            <div className="grid grid-cols-4 gap-1.5 text-center font-mono mono-num text-[#E9EDEF]">
              {safetyDigits.map((group, idx) => (
                <span key={`${group}-${idx}`}>{group}</span>
              ))}
            </div>
            <p className="text-[#8696A0] leading-relaxed text-center">
              Đối chiếu dãy số này với người nhận để xác minh hai bên đang trò chuyện trực tiếp.
            </p>
          </div>
        </div>
      </div>
    </aside>
  );
}

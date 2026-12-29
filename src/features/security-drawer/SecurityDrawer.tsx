'use client';

import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, ShieldCheck, X } from 'lucide-react';
import {
  apiFetchMessageAudit,
  type AuditDatabaseRecord,
  type DirectoryUser,
} from '@/features/chat/api-client';
import { getCurveDisplayLabel } from '@/features/shared/helpers';
import type { DecryptedMessageItem } from '@/lib/crypto/types';
import {
  isPlaintextDemoEnvelope,
  PLAINTEXT_DEMO_SUITE,
  type CipherSuiteId,
} from '@/lib/protocol/schemas';

interface SecurityDrawerProps {
  open: boolean;
  widthPx: number;
  activePeer: DirectoryUser | null;
  activeSuite: CipherSuiteId;
  selectedMessage: DecryptedMessageItem | null;
  onClose: () => void;
}

export function SecurityDrawer({
  open,
  widthPx,
  activePeer,
  activeSuite,
  selectedMessage,
  onClose,
}: SecurityDrawerProps) {
  const [auditRecord, setAuditRecord] = useState<AuditDatabaseRecord | null>(null);
  const [showRawJson, setShowRawJson] = useState(false);

  useEffect(() => {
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

  const isPlain = selectedMessage?.suite === PLAINTEXT_DEMO_SUITE;
  const effectiveSuite: CipherSuiteId =
    selectedMessage && selectedMessage.suite !== PLAINTEXT_DEMO_SUITE
      ? selectedMessage.suite
      : activeSuite;
  const curveLabel = isPlain ? 'Chưa mã hóa' : getCurveDisplayLabel(effectiveSuite);
  const isNistP256 = !isPlain && effectiveSuite === 'ECC-P256-AESGCM-v1';
  const cipherMetricLabel = isNistP256 ? 'AES-256' : 'Mã hóa tin';
  const signatureMetricLabel = isNistP256 ? 'ECDSA' : 'Chữ ký số';
  const payloadHeading = isPlain ? 'Nội dung lưu trên máy chủ' : 'Bản mã lưu trên máy chủ';

  const displayedEnvelope = auditRecord?.envelope ?? selectedMessage?.envelope ?? null;
  const displayedPayload = displayedEnvelope
    ? isPlaintextDemoEnvelope(displayedEnvelope)
      ? displayedEnvelope.plaintext
      : displayedEnvelope.ciphertext
    : 'Chưa có tin nhắn được chọn';
  const displayedSignature = displayedEnvelope
    ? isPlaintextDemoEnvelope(displayedEnvelope)
      ? 'Không có chữ ký số'
      : displayedEnvelope.sig
    : 'Chưa có dữ liệu';
  const metrics = selectedMessage?.metrics ?? { ecdhMs: 0, aeadMs: 0, signatureMs: 0, totalMs: 0 };

  return (
    <aside
      style={{ '--drawer-w': `${widthPx}px` } as React.CSSProperties}
      className="fixed md:static inset-y-0 right-0 z-40 w-full max-w-[370px] md:max-w-none md:w-[var(--drawer-w)] shrink-0 h-full flex flex-col bg-white border-l border-slate-200 shadow-2xl md:shadow-none"
      aria-label="Thông tin bảo mật"
    >
      <div className="h-14 px-4 flex items-center justify-between shrink-0 border-b border-slate-200 bg-white">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#0F766E]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-[#0F172A]">Thông tin bảo mật</h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#475569] hover:text-[#0F172A] hover:bg-slate-100 transition-colors"
          aria-label="Đóng"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-5 text-xs select-text">
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-[#334155]">Thời gian xử lý thực tế</h3>
            <span
              className={`font-mono font-semibold px-2 py-0.5 rounded-md ${
                isPlain
                  ? 'bg-[#FFFBEB] text-[#92400E] border border-[#FCD34D]'
                  : 'bg-[#F0FDFA] text-[#0F766E] border border-[#CCFBF1]'
              }`}
            >
              {curveLabel}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-2 font-mono mono-num">
            <div className="p-2.5 rounded-xl bg-[#F8FAFC] border border-slate-200">
              <div className="text-[#475569]">ECDH</div>
              <div className="text-sm font-bold text-[#0F766E] mt-0.5">
                {metrics.ecdhMs.toFixed(2)} ms
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-[#F8FAFC] border border-slate-200">
              <div className="text-[#475569]">{cipherMetricLabel}</div>
              <div className="text-sm font-bold text-[#0F172A] mt-0.5">
                {metrics.aeadMs.toFixed(2)} ms
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-[#F8FAFC] border border-slate-200">
              <div className="text-[#475569]">{signatureMetricLabel}</div>
              <div className="text-sm font-bold text-[#0F766E] mt-0.5">
                {metrics.signatureMs.toFixed(2)} ms
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-2 pb-4">
          <h3 className="font-semibold text-[#334155]">Dữ liệu lưu trên máy chủ</h3>
          <div className="p-3.5 rounded-xl space-y-2.5 bg-[#F8FAFC] border border-slate-200">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#475569]">Đường cong</span>
              <span className="font-mono font-semibold text-[#0F172A]">{curveLabel}</span>
            </div>
            <div className="space-y-1">
              <div className="text-[#475569] font-medium">{payloadHeading}</div>
              <div className="font-mono text-[#0F172A] break-all p-2.5 rounded-lg bg-white border border-slate-300 resize-y overflow-auto min-h-[48px]">
                {displayedPayload}
              </div>
            </div>
            <div className="space-y-1">
              <div className="text-[#475569] font-medium">Chữ ký số</div>
              <div className="font-mono text-[#0F172A] break-all p-2.5 rounded-lg bg-white border border-slate-300 resize-y overflow-auto min-h-[48px]">
                {displayedSignature}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowRawJson((prev) => !prev)}
            className="focus-ring cursor-pointer text-xs font-semibold text-[#0F766E] hover:text-[#115E59] inline-flex items-center gap-1 py-1.5 transition-colors"
          >
            <span>{showRawJson ? 'Ẩn dữ liệu gốc' : 'Xem dữ liệu gốc'}</span>
            {showRawJson ? (
              <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>

          {showRawJson && (
            <pre className="p-3 rounded-xl font-mono overflow-auto resize-y min-h-[180px] leading-relaxed whitespace-pre-wrap break-all bg-[#F8FAFC] border border-slate-300 text-[#0F172A]">
              {JSON.stringify(auditRecord ?? displayedEnvelope, null, 2)}
            </pre>
          )}
        </div>
      </div>
    </aside>
  );
}

'use client';

import React, { useEffect, useRef, useState } from 'react';
import {
  Check,
  CheckCheck,
  ChevronLeft,
  Lock,
  LockOpen,
  Send,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type { DirectoryUser } from '@/features/chat/api-client';
import { formatShortTime, getAvatarStyle } from '@/features/shared/helpers';
import type { DecryptedMessageItem } from '@/lib/crypto/types';

interface ChatThreadProps {
  visibleOnMobile: boolean;
  activePeer: DirectoryUser | null;
  messages: DecryptedMessageItem[];
  selectedMsgId: string | null;
  encryptionEnabled: boolean;
  showKeyChangeWarning: boolean;
  blockedTamperCount: number;
  sendError: string | null;
  sending: boolean;
  onAckKeyChange: () => void;
  onDismissTamperAlert: () => void;
  onRecallMessage: (msgId: string) => Promise<void>;
  onClearConversation: () => Promise<void>;
  onMobileBack: () => void;
  onOpenSecurity: (msgId?: string) => void;
  onSendMessage: (plaintext: string) => Promise<void>;
}

export function ChatThread({
  visibleOnMobile,
  activePeer,
  messages,
  selectedMsgId,
  encryptionEnabled,
  showKeyChangeWarning,
  blockedTamperCount,
  sendError,
  sending,
  onAckKeyChange,
  onDismissTamperAlert,
  onRecallMessage,
  onClearConversation,
  onMobileBack,
  onOpenSecurity,
  onSendMessage,
}: ChatThreadProps) {
  const [draft, setDraft] = useState('');
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, activePeer?.id]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const clean = draft.trim();
    if (!clean || !activePeer || sending) {
      return;
    }
    setDraft('');
    await onSendMessage(clean);
  }

  if (!activePeer) {
    return (
      <section className="hidden md:flex flex-1 h-full items-center justify-center chat-wallpaper p-6">
        <div className="max-w-sm text-center space-y-3 p-6 rounded-2xl bg-white border border-slate-200 shadow-sm">
          <div className="w-11 h-11 rounded-full mx-auto flex items-center justify-center bg-[#F0FDFA] text-[#0F766E] border border-[#CCFBF1]">
            <Lock className="w-5 h-5" aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-[#0F172A]">
            Chọn một người dùng để bắt đầu trò chuyện.
          </p>
          <p className="text-xs text-[#475569] leading-relaxed">
            Tin nhắn trong cuộc trò chuyện được mã hóa đầu cuối trên thiết bị của bạn.
          </p>
        </div>
      </section>
    );
  }

  const avatar = getAvatarStyle(activePeer.username);

  return (
    <section
      className={`${
        visibleOnMobile ? 'flex' : 'hidden md:flex'
      } flex-1 h-full flex-col min-w-0 relative`}
    >
      <header className="h-14 px-3 sm:px-4 flex items-center justify-between gap-3 shrink-0 bg-white border-b border-slate-200">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <button
            type="button"
            onClick={onMobileBack}
            className="md:hidden focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center shrink-0 text-[#475569] hover:bg-slate-100"
            aria-label="Quay lại"
          >
            <ChevronLeft className="w-5 h-5" aria-hidden="true" />
          </button>

          <button
            type="button"
            onClick={() => onOpenSecurity()}
            className="focus-ring cursor-pointer flex items-center gap-3 text-left min-w-0 rounded-lg py-1 pr-2 hover:bg-slate-50 transition-colors"
          >
            <div
              className="w-9 h-9 rounded-full flex items-center justify-center text-xs font-semibold shrink-0 text-white shadow-xs"
              style={{ backgroundColor: avatar.backgroundColor }}
            >
              {avatar.initials}
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold truncate text-[#0F172A]">
                {activePeer.username}
              </div>
              <div
                className={`text-xs truncate ${
                  activePeer.online ? 'text-[#0F766E] font-medium' : 'text-[#475569]'
                }`}
              >
                {activePeer.online ? 'Đang hoạt động' : 'Ngoại tuyến'}
              </div>
            </div>
          </button>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => void onClearConversation()}
              className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#475569] hover:text-[#B91C1C] hover:bg-[#FEF2F2] transition-colors shrink-0"
              aria-label="Xóa cuộc trò chuyện"
              title="Xóa cuộc trò chuyện"
            >
              <Trash2 className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={() => onOpenSecurity()}
            className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#0F766E] hover:bg-[#F0FDFA] transition-colors shrink-0"
            aria-label="Thông tin bảo mật"
            title="Thông tin bảo mật"
          >
            <Lock className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </header>

      <div className="flex-1 overflow-y-auto chat-wallpaper px-3 sm:px-6 md:px-10 py-4 space-y-2.5 select-text">
        <div className="flex justify-center pb-2">
          <button
            type="button"
            onClick={() => onOpenSecurity()}
            className={`focus-ring cursor-pointer max-w-md px-3.5 py-2 rounded-xl text-center text-xs leading-relaxed flex items-center gap-2 border shadow-xs transition-colors ${
              encryptionEnabled
                ? 'bg-white text-[#334155] border-slate-200 hover:bg-slate-50'
                : 'bg-[#FFFBEB] text-[#92400E] border-[#FCD34D] font-medium'
            }`}
          >
            {encryptionEnabled ? (
              <>
                <Lock className="w-3.5 h-3.5 shrink-0 text-[#0F766E]" aria-hidden="true" />
                <span>Tin nhắn trong cuộc trò chuyện này được mã hóa đầu cuối.</span>
              </>
            ) : (
              <>
                <LockOpen className="w-3.5 h-3.5 shrink-0 text-[#B45309]" aria-hidden="true" />
                <span>Chưa bật mã hóa đầu cuối</span>
              </>
            )}
          </button>
        </div>

        {blockedTamperCount > 0 && (
          <div
            role="alert"
            className="max-w-lg mx-auto p-3 rounded-xl bg-[#FEF2F2] border border-[#FCA5A5] shadow-xs text-xs flex items-center justify-between gap-3"
          >
            <div className="flex items-start gap-2 leading-relaxed text-[#7F1D1D]">
              <ShieldAlert className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <span className="font-semibold text-[#B91C1C]">
                  Đã chặn {blockedTamperCount} tin nhắn bị can thiệp.
                </span>{' '}
                Chữ ký số không hợp lệ nên nội dung giả mạo đã bị hủy bỏ.
              </div>
            </div>
            <button
              type="button"
              onClick={onDismissTamperAlert}
              className="focus-ring cursor-pointer px-3 py-1.5 min-h-[36px] rounded-lg bg-[#B91C1C] hover:bg-[#991B1B] text-white font-semibold transition-colors shrink-0"
            >
              Đã hiểu
            </button>
          </div>
        )}

        {showKeyChangeWarning && (
          <div
            role="alert"
            className="max-w-lg mx-auto p-3 rounded-xl bg-[#FFFBEB] border border-[#FCD34D] shadow-xs text-xs flex items-center justify-between gap-3"
          >
            <div className="leading-relaxed text-[#78350F]">
              <span className="font-semibold text-[#92400E]">Khóa bảo mật đã thay đổi.</span> Người
              nhận vừa thiết lập lại thiết bị mới.
            </div>
            <button
              type="button"
              onClick={onAckKeyChange}
              className="focus-ring cursor-pointer px-3 py-1.5 min-h-[36px] rounded-lg bg-[#B45309] hover:bg-[#92400E] text-white font-semibold transition-colors shrink-0"
            >
              Đã hiểu
            </button>
          </div>
        )}

        {sendError && (
          <div
            role="alert"
            className="max-w-lg mx-auto p-3 rounded-xl bg-[#FEF2F2] border border-[#FCA5A5] text-xs text-[#991B1B]"
          >
            {sendError}
          </div>
        )}

        <div className="space-y-2">
          {messages.map((msg) => (
            <div
              key={msg.msgId}
              className={`group/row flex items-center gap-1.5 ${msg.mine ? 'justify-end' : 'justify-start'}`}
            >
              {msg.mine && (
                <button
                  type="button"
                  onClick={() => void onRecallMessage(msg.msgId)}
                  className="focus-ring cursor-pointer w-9 h-9 rounded-full flex items-center justify-center text-[#475569] opacity-75 sm:opacity-0 sm:group-hover/row:opacity-100 sm:focus:opacity-100 hover:text-[#B91C1C] hover:bg-[#FEF2F2] transition-all shrink-0"
                  aria-label="Thu hồi tin nhắn"
                  title="Thu hồi tin nhắn"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
              <button
                type="button"
                onClick={() => onOpenSecurity(msg.msgId)}
                title="Bấm để xem thông tin bảo mật"
                className={`focus-ring group text-left max-w-[85%] sm:max-w-[70%] px-3.5 py-2.5 rounded-2xl shadow-sm transition-all cursor-pointer ${
                  msg.mine
                    ? 'bg-[#0F766E] text-white rounded-br-sm'
                    : 'bg-white text-[#0F172A] border border-slate-200 rounded-bl-sm'
                } ${
                  selectedMsgId === msg.msgId
                    ? 'ring-2 ring-[#0F766E] ring-offset-1 ring-offset-[#F1F5F9]'
                    : ''
                }`}
              >
                <p
                  className={`text-sm leading-relaxed whitespace-pre-wrap break-words ${
                    msg.mine ? 'text-white' : 'text-[#0F172A]'
                  }`}
                >
                  {msg.text}
                </p>
                <div
                  className={`flex items-center justify-end gap-1.5 mt-1 text-[11px] ${
                    msg.mine ? 'text-[#CCFBF1]' : 'text-[#475569]'
                  }`}
                >
                  <span>{formatShortTime(msg.sentAt)}</span>
                  {msg.mine &&
                    (msg.status === 'DELIVERED' ? (
                      <CheckCheck className="w-3.5 h-3.5 text-white" aria-hidden="true" />
                    ) : (
                      <Check className="w-3.5 h-3.5 text-[#CCFBF1]" aria-hidden="true" />
                    ))}
                </div>
              </button>
            </div>
          ))}
        </div>
        <div ref={endRef} />
      </div>

      <form
        onSubmit={handleSubmit}
        className="px-3 sm:px-4 py-2.5 flex items-center gap-2 shrink-0 bg-white border-t border-slate-200"
      >
        <label htmlFor="msg-input" className="sr-only">
          Nhập tin nhắn
        </label>
        <input
          id="msg-input"
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="Nhập tin nhắn..."
          autoComplete="off"
          className="focus-ring flex-1 px-4 py-2.5 min-h-[44px] rounded-full text-sm bg-[#F8FAFC] border border-slate-300 text-[#0F172A] placeholder:text-[#64748B]"
        />
        <button
          type="submit"
          disabled={sending || !draft.trim()}
          className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center shrink-0 text-white bg-[#0F766E] hover:bg-[#115E59] transition-colors disabled:opacity-50"
          aria-label="Gửi tin nhắn"
        >
          <Send className="w-4 h-4" aria-hidden="true" />
        </button>
      </form>
    </section>
  );
}

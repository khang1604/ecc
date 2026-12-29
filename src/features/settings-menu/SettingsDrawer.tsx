'use client';

import React, { useState } from 'react';
import { LogOut, X } from 'lucide-react';
import { getAvatarStyle } from '@/features/shared/helpers';
import type { CipherSuiteId } from '@/lib/protocol/schemas';

interface SettingsDrawerProps {
  open: boolean;
  username: string;
  activeSuite: CipherSuiteId;
  encryptionEnabled: boolean;
  telemetryCount: number;
  onClose: () => void;
  onChangeSuite: (suite: CipherSuiteId) => void;
  onChangeEncryptionEnabled: (enabled: boolean) => void;
  onExportCsv: () => void;
  onExportJson: () => void;
  onResetKeys: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export function SettingsDrawer({
  open,
  username,
  activeSuite,
  encryptionEnabled,
  telemetryCount,
  onClose,
  onChangeSuite,
  onChangeEncryptionEnabled,
  onExportCsv,
  onExportJson,
  onResetKeys,
  onLogout,
}: SettingsDrawerProps) {
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!open) {
    return null;
  }

  const avatar = getAvatarStyle(username);

  async function handleResetClick() {
    setBusy(true);
    try {
      await onResetKeys();
      setNotice('Đã tạo lại khóa mới cho thiết bị này.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/35 flex"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-[290px] h-full flex flex-col bg-white border-r border-slate-200 shadow-2xl">
        <div className="p-5 space-y-3 border-b border-slate-200">
          <div className="flex items-center justify-between">
            <div
              className="w-11 h-11 rounded-full flex items-center justify-center text-sm font-bold text-white shadow-xs"
              style={{ backgroundColor: avatar.backgroundColor }}
            >
              {avatar.initials}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#475569] hover:text-[#0F172A] hover:bg-slate-100 transition-colors"
              aria-label="Đóng menu"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
          <div>
            <div className="text-sm font-semibold text-[#0F172A]">{username}</div>
            <div className="text-xs font-medium text-[#0F766E]">Đang hoạt động</div>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-4 text-xs">
          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#334155]">Chế độ truyền tin</div>
            <label
              className={`flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl border cursor-pointer transition-colors ${
                encryptionEnabled
                  ? 'bg-[#F0FDFA] border-[#0F766E]'
                  : 'bg-[#F8FAFC] border-slate-200 hover:bg-slate-100'
              }`}
            >
              <input
                type="radio"
                name="settings-mode"
                checked={encryptionEnabled}
                onChange={() => onChangeEncryptionEnabled(true)}
                className="accent-[#0F766E]"
              />
              <div>
                <div className="font-semibold text-[#0F172A]">Đã mã hóa đầu cuối</div>
                <div className="text-[#475569]">Bảo vệ bằng khóa công khai và chữ ký số</div>
              </div>
            </label>
            <label
              className={`flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl border cursor-pointer transition-colors ${
                !encryptionEnabled
                  ? 'bg-[#FFFBEB] border-[#D97706]'
                  : 'bg-[#F8FAFC] border-slate-200 hover:bg-slate-100'
              }`}
            >
              <input
                type="radio"
                name="settings-mode"
                checked={!encryptionEnabled}
                onChange={() => onChangeEncryptionEnabled(false)}
                className="accent-[#B45309]"
              />
              <div>
                <div className="font-semibold text-[#92400E]">Chưa mã hóa</div>
                <div className="text-[#475569]">Gửi văn bản rõ để đối chứng tấn công</div>
              </div>
            </label>
          </div>

          {encryptionEnabled && (
            <div className="space-y-1.5">
              <div className="px-2 font-semibold text-[#334155]">Đường cong mã hóa</div>
              <label
                className={`flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl border cursor-pointer transition-colors ${
                  activeSuite === 'ECC-25519-CHACHA-v1'
                    ? 'bg-[#F0FDFA] border-[#0F766E]'
                    : 'bg-[#F8FAFC] border-slate-200 hover:bg-slate-100'
                }`}
              >
                <input
                  type="radio"
                  name="settings-suite"
                  checked={activeSuite === 'ECC-25519-CHACHA-v1'}
                  onChange={() => onChangeSuite('ECC-25519-CHACHA-v1')}
                  className="accent-[#0F766E]"
                />
                <div>
                  <div className="font-semibold text-[#0F172A]">Curve25519</div>
                  <div className="text-[#475569]">Tốc độ cao, mặc định</div>
                </div>
              </label>
              <label
                className={`flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl border cursor-pointer transition-colors ${
                  activeSuite === 'ECC-P256-AESGCM-v1'
                    ? 'bg-[#F0FDFA] border-[#0F766E]'
                    : 'bg-[#F8FAFC] border-slate-200 hover:bg-slate-100'
                }`}
              >
                <input
                  type="radio"
                  name="settings-suite"
                  checked={activeSuite === 'ECC-P256-AESGCM-v1'}
                  onChange={() => onChangeSuite('ECC-P256-AESGCM-v1')}
                  className="accent-[#0F766E]"
                />
                <div>
                  <div className="font-semibold text-[#0F172A]">NIST P-256</div>
                  <div className="text-[#475569]">ECDH, ECDSA và AES-256</div>
                </div>
              </label>
            </div>
          )}

          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#334155]">Dữ liệu đo cho báo cáo</div>
            <div className="p-3 rounded-xl bg-[#F8FAFC] border border-slate-200 space-y-2">
              <p className="text-[#475569] leading-relaxed">
                Tải bảng thời gian xử lý thực tế đã ghi nhận trong phiên trò chuyện. Tổng số{' '}
                {telemetryCount} mẫu.
              </p>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => {
                    onExportCsv();
                    setNotice('Đã tải xuống file CSV số liệu đo.');
                  }}
                  className="focus-ring cursor-pointer py-2 min-h-[40px] rounded-lg font-semibold text-white bg-[#0F766E] hover:bg-[#115E59] transition-colors"
                >
                  Tải file CSV
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onExportJson();
                    setNotice('Đã tải xuống file JSON số liệu đo.');
                  }}
                  className="focus-ring cursor-pointer py-2 min-h-[40px] rounded-lg font-medium bg-white border border-slate-300 text-[#0F172A] hover:bg-slate-100 transition-colors"
                >
                  Tải file JSON
                </button>
              </div>
              {notice && (
                <div role="status" className="text-xs font-medium text-[#0F766E] pt-1">
                  {notice}
                </div>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#334155]">Quản lý khóa</div>
            <button
              type="button"
              disabled={busy}
              onClick={handleResetClick}
              className="focus-ring cursor-pointer w-full py-2.5 px-3 min-h-[44px] rounded-xl font-semibold bg-[#FEF2F2] border border-[#FCA5A5] text-[#B91C1C] hover:bg-[#FEE2E2] transition-colors text-left disabled:opacity-60"
            >
              Tạo lại khóa mới
            </button>
          </div>
        </div>

        <div className="p-3 border-t border-slate-200">
          <button
            type="button"
            onClick={onLogout}
            className="focus-ring cursor-pointer w-full py-2.5 min-h-[44px] rounded-xl text-xs font-semibold flex items-center justify-center gap-2 bg-[#F1F5F9] hover:bg-slate-200 border border-slate-200 text-[#0F172A] transition-colors"
          >
            <LogOut className="w-4 h-4" aria-hidden="true" />
            <span>Đăng xuất</span>
          </button>
        </div>
      </div>
    </div>
  );
}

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
      className="fixed inset-0 z-50 bg-black/55 flex"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-[290px] h-full flex flex-col bg-[#111B21] border-r border-[#8696A0]/15 shadow-2xl">
        <div className="p-5 space-y-3 border-b border-[#8696A0]/15">
          <div className="flex items-center justify-between">
            <div
              className="w-11 h-11 rounded-full flex items-center justify-center text-sm font-bold text-white"
              style={{ backgroundColor: avatar.backgroundColor }}
            >
              {avatar.initials}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center text-[#8696A0] hover:bg-[#202C33]"
              aria-label="Đóng menu"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
          <div>
            <div className="text-sm font-semibold text-[#E9EDEF]">{username}</div>
            <div className="text-xs text-[#00A884]">Đang hoạt động</div>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-4 text-xs">
          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#8696A0]">Chế độ truyền tin</div>
            <label className="flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl bg-[#202C33] cursor-pointer">
              <input
                type="radio"
                name="settings-mode"
                checked={encryptionEnabled}
                onChange={() => onChangeEncryptionEnabled(true)}
                className="accent-[#00A884]"
              />
              <div>
                <div className="font-medium text-[#E9EDEF]">Đã mã hóa đầu cuối</div>
                <div className="text-[#8696A0]">Bảo vệ bằng khóa công khai và chữ ký số</div>
              </div>
            </label>
            <label className="flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl bg-[#202C33] cursor-pointer">
              <input
                type="radio"
                name="settings-mode"
                checked={!encryptionEnabled}
                onChange={() => onChangeEncryptionEnabled(false)}
                className="accent-[#F59E0B]"
              />
              <div>
                <div className="font-medium text-[#F59E0B]">Chưa mã hóa</div>
                <div className="text-[#8696A0]">Gửi văn bản rõ để đối chứng tấn công</div>
              </div>
            </label>
          </div>

          {encryptionEnabled && (
            <div className="space-y-1.5">
              <div className="px-2 font-semibold text-[#8696A0]">Đường cong mã hóa</div>
              <label className="flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl bg-[#202C33] cursor-pointer">
                <input
                  type="radio"
                  name="settings-suite"
                  checked={activeSuite === 'ECC-25519-CHACHA-v1'}
                  onChange={() => onChangeSuite('ECC-25519-CHACHA-v1')}
                  className="accent-[#00A884]"
                />
                <div>
                  <div className="font-medium text-[#E9EDEF]">Curve25519</div>
                  <div className="text-[#8696A0]">Tốc độ cao, mặc định</div>
                </div>
              </label>
              <label className="flex items-center gap-2.5 p-2.5 min-h-[44px] rounded-xl bg-[#202C33] cursor-pointer">
                <input
                  type="radio"
                  name="settings-suite"
                  checked={activeSuite === 'ECC-P256-AESGCM-v1'}
                  onChange={() => onChangeSuite('ECC-P256-AESGCM-v1')}
                  className="accent-[#00A884]"
                />
                <div>
                  <div className="font-medium text-[#E9EDEF]">NIST P-256</div>
                  <div className="text-[#8696A0]">ECDH, ECDSA và AES-256</div>
                </div>
              </label>
            </div>
          )}

          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#8696A0]">Dữ liệu đo cho báo cáo</div>
            <div className="p-3 rounded-xl bg-[#202C33] space-y-2">
              <p className="text-[#8696A0] leading-relaxed">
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
                  className="focus-ring cursor-pointer py-2 min-h-[40px] rounded-lg font-semibold text-white bg-[#00A884] hover:bg-[#06CF9C]"
                >
                  Tải file CSV
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onExportJson();
                    setNotice('Đã tải xuống file JSON số liệu đo.');
                  }}
                  className="focus-ring cursor-pointer py-2 min-h-[40px] rounded-lg font-medium bg-[#111B21] border border-[#8696A0]/25 text-[#E9EDEF]"
                >
                  Tải file JSON
                </button>
              </div>
              {notice && (
                <div role="status" className="text-xs text-[#00A884] pt-1">
                  {notice}
                </div>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="px-2 font-semibold text-[#8696A0]">Quản lý khóa</div>
            <button
              type="button"
              disabled={busy}
              onClick={handleResetClick}
              className="focus-ring cursor-pointer w-full py-2.5 px-3 min-h-[44px] rounded-xl font-medium bg-[#F15C6D]/15 text-[#F15C6D] text-left disabled:opacity-60"
            >
              Tạo lại khóa mới
            </button>
          </div>
        </div>

        <div className="p-3 border-t border-[#8696A0]/15">
          <button
            type="button"
            onClick={onLogout}
            className="focus-ring cursor-pointer w-full py-2.5 min-h-[44px] rounded-xl text-xs font-medium flex items-center justify-center gap-2 bg-[#202C33] text-[#E9EDEF]"
          >
            <LogOut className="w-4 h-4" aria-hidden="true" />
            <span>Đăng xuất</span>
          </button>
        </div>
      </div>
    </div>
  );
}

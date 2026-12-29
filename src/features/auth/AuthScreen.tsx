'use client';

import React, { useState } from 'react';
import { Lock, MessageSquare } from 'lucide-react';
import {
  apiLogin,
  apiRegister,
  apiResetDeviceKeys,
  type AuthSessionUser,
} from '@/features/chat/api-client';
import { mapErrorCodeToNaturalVietnamese } from '@/features/shared/helpers';
import { generateDualSuiteRegistrationBundles } from '@/lib/crypto/keygen';
import { loadDeviceKeys, saveDeviceKeys } from '@/lib/crypto/keystore';
import type { DeviceKeyBundle } from '@/lib/crypto/types';

interface AuthScreenProps {
  pendingKeySetupUser: AuthSessionUser | null;
  onAuthenticated: (user: AuthSessionUser, keys: DeviceKeyBundle, keyChanged: boolean) => void;
}

export function AuthScreen({ pendingKeySetupUser, onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [needsNewDeviceKeys, setNeedsNewDeviceKeys] = useState<AuthSessionUser | null>(
    pendingKeySetupUser,
  );

  const activeNewDeviceUser = needsNewDeviceKeys ?? pendingKeySetupUser;

  async function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    const cleanUser = username.trim().toLowerCase();
    if (!/^[a-z0-9_]{3,32}$/.test(cleanUser) || password.length < 8) {
      setErrorMsg(mapErrorCodeToNaturalVietnamese('VALIDATION_ERROR'));
      return;
    }

    setLoading(true);
    try {
      if (mode === 'register') {
        const gen = await generateDualSuiteRegistrationBundles(cleanUser, 25, false);
        const regRes = await apiRegister(cleanUser, password, gen.uploadBundles);
        if (!regRes.ok) {
          setErrorMsg(mapErrorCodeToNaturalVietnamese(regRes.code));
          return;
        }
        const bundle: DeviceKeyBundle = {
          userId: regRes.data.user.id,
          username: regRes.data.user.username,
          keyVersion: regRes.data.user.keyVersion,
          curve25519: gen.curve25519,
          p256: gen.p256,
        };
        await saveDeviceKeys(bundle);
        onAuthenticated(regRes.data.user, bundle, false);
        return;
      }

      const loginRes = await apiLogin(cleanUser, password);
      if (!loginRes.ok) {
        setErrorMsg(mapErrorCodeToNaturalVietnamese(loginRes.code));
        return;
      }
      const existingKeys = await loadDeviceKeys(loginRes.data.user.id);
      if (!existingKeys) {
        setNeedsNewDeviceKeys(loginRes.data.user);
        return;
      }
      onAuthenticated(loginRes.data.user, existingKeys, false);
    } catch {
      setErrorMsg(mapErrorCodeToNaturalVietnamese());
    } finally {
      setLoading(false);
    }
  }

  async function handleConfirmNewDeviceKeys() {
    if (!activeNewDeviceUser) {
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const gen = await generateDualSuiteRegistrationBundles(
        activeNewDeviceUser.username,
        25,
        false,
      );
      const resetRes = await apiResetDeviceKeys(gen.uploadBundles);
      if (!resetRes.ok) {
        setErrorMsg(mapErrorCodeToNaturalVietnamese(resetRes.code));
        return;
      }
      const updatedUser: AuthSessionUser = {
        ...activeNewDeviceUser,
        keyVersion: resetRes.data.keyVersion,
        ik25519SignPub: gen.curve25519.ikSignPubB64,
        ikP256SignPub: gen.p256.ikSignPubB64,
      };
      const bundle: DeviceKeyBundle = {
        userId: updatedUser.id,
        username: updatedUser.username,
        keyVersion: updatedUser.keyVersion,
        curve25519: gen.curve25519,
        p256: gen.p256,
      };
      await saveDeviceKeys(bundle);
      onAuthenticated(updatedUser, bundle, true);
    } catch {
      setErrorMsg(mapErrorCodeToNaturalVietnamese());
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="h-full w-full flex items-center justify-center p-4 bg-[#F1F5F9]">
      <div className="w-full max-w-sm rounded-2xl p-6 sm:p-7 space-y-5 shadow-lg bg-white border border-slate-200">
        <div className="text-center space-y-2">
          <div className="w-12 h-12 rounded-2xl mx-auto flex items-center justify-center bg-[#F0FDFA] text-[#0F766E] border border-[#CCFBF1]">
            <MessageSquare className="w-6 h-6" aria-hidden="true" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-[#0F172A]">Tin nhắn bảo mật</h1>
          <p className="text-xs leading-relaxed text-[#475569]">
            Đăng nhập hoặc tạo tài khoản mới để bắt đầu trò chuyện.
          </p>
        </div>

        <div className="grid grid-cols-2 gap-1 p-1 rounded-xl text-xs font-medium bg-[#F1F5F9] border border-slate-200">
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setErrorMsg(null);
            }}
            className={`focus-ring cursor-pointer py-2 rounded-lg transition-colors ${
              mode === 'login'
                ? 'bg-white text-[#0F172A] shadow-sm font-semibold'
                : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Đăng nhập
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('register');
              setErrorMsg(null);
              setNeedsNewDeviceKeys(null);
            }}
            className={`focus-ring cursor-pointer py-2 rounded-lg transition-colors ${
              mode === 'register'
                ? 'bg-white text-[#0F172A] shadow-sm font-semibold'
                : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Tạo tài khoản
          </button>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="p-3 rounded-xl text-xs leading-relaxed bg-[#FEF2F2] border border-[#FCA5A5] text-[#991B1B]"
          >
            {errorMsg}
          </div>
        )}

        {activeNewDeviceUser ? (
          <div className="p-3.5 rounded-xl space-y-2.5 bg-[#FFFBEB] border border-[#FCD34D] text-xs">
            <div className="font-semibold text-[#92400E]">Thiết bị mới chưa có khóa bí mật</div>
            <p className="text-[#78350F] leading-relaxed">
              Khóa bí mật chỉ được lưu trên thiết bị của bạn và không lưu trên máy chủ. Hãy tạo
              khóa mới cho máy này để tiếp tục nhắn tin.
            </p>
            <button
              type="button"
              disabled={loading}
              onClick={handleConfirmNewDeviceKeys}
              className="focus-ring cursor-pointer w-full py-2 min-h-[44px] rounded-lg font-semibold text-white bg-[#B45309] hover:bg-[#92400E] transition-colors disabled:opacity-60"
            >
              {loading ? 'Đang tạo khóa...' : 'Tạo khóa mới cho máy này'}
            </button>
          </div>
        ) : (
          <form onSubmit={handleFormSubmit} className="space-y-3.5">
            <div className="space-y-1.5">
              <label htmlFor="auth-user" className="block text-xs font-medium text-[#334155]">
                Tên đăng nhập
              </label>
              <input
                id="auth-user"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Nhập tên đăng nhập"
                autoComplete="username"
                required
                className="focus-ring w-full px-3.5 py-2.5 min-h-[44px] rounded-xl text-sm bg-[#F8FAFC] border border-slate-300 text-[#0F172A] placeholder:text-[#64748B]"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="auth-pass" className="block text-xs font-medium text-[#334155]">
                Mật khẩu
              </label>
              <input
                id="auth-pass"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Ít nhất 8 ký tự"
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                required
                className="focus-ring w-full px-3.5 py-2.5 min-h-[44px] rounded-xl text-sm bg-[#F8FAFC] border border-slate-300 text-[#0F172A] placeholder:text-[#64748B]"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="focus-ring cursor-pointer w-full py-2.5 min-h-[44px] rounded-xl text-sm font-semibold text-white bg-[#0F766E] hover:bg-[#115E59] transition-colors disabled:opacity-60"
            >
              {loading
                ? 'Đang xử lý...'
                : mode === 'login'
                  ? 'Đăng nhập'
                  : 'Tạo tài khoản'}
            </button>
          </form>
        )}

        <div className="flex items-center justify-center gap-1.5 text-xs pt-1 text-[#475569]">
          <Lock className="w-3.5 h-3.5 text-[#0F766E]" aria-hidden="true" />
          <span>Tin nhắn được mã hóa đầu cuối</span>
        </div>
      </div>
    </main>
  );
}

'use client';

import React, { useEffect, useState } from 'react';
import { AuthScreen } from '@/features/auth/AuthScreen';
import { ChatSidebar } from '@/features/chat/ChatSidebar';
import { ChatThread } from '@/features/chat/ChatThread';
import { useChatController } from '@/features/chat/useChatController';
import { SecurityDrawer } from '@/features/security-drawer/SecurityDrawer';
import { SettingsDrawer } from '@/features/settings-menu/SettingsDrawer';

const DEFAULT_SIDEBAR_WIDTH = 340;
const MIN_SIDEBAR_WIDTH = 220;
const MAX_SIDEBAR_WIDTH = 520;
const DEFAULT_DRAWER_WIDTH = 370;
const MIN_DRAWER_WIDTH = 300;
const MAX_DRAWER_WIDTH = 860;

type DragTarget = 'sidebar' | 'drawer' | null;

export default function HomePage() {
  const ctrl = useChatController();
  const [menuOpen, setMenuOpen] = useState(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [selectedMsgId, setSelectedMsgId] = useState<string | null>(null);
  const [sidebarWidth, setSidebarWidth] = useState(DEFAULT_SIDEBAR_WIDTH);
  const [drawerWidth, setDrawerWidth] = useState(DEFAULT_DRAWER_WIDTH);
  const [dragTarget, setDragTarget] = useState<DragTarget>(null);

  useEffect(() => {
    if (!dragTarget) {
      return;
    }
    const handlePointerMove = (evt: PointerEvent) => {
      if (dragTarget === 'sidebar') {
        const clamped = Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, evt.clientX));
        setSidebarWidth(Math.round(clamped));
      } else {
        const nextWidth = window.innerWidth - evt.clientX;
        const clamped = Math.min(MAX_DRAWER_WIDTH, Math.max(MIN_DRAWER_WIDTH, nextWidth));
        setDrawerWidth(Math.round(clamped));
      }
    };
    const handlePointerUp = () => setDragTarget(null);

    window.addEventListener('pointermove', handlePointerMove);
    window.addEventListener('pointerup', handlePointerUp);
    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerup', handlePointerUp);
    };
  }, [dragTarget]);

  if (ctrl.booting) {
    return (
      <main className="h-full w-full flex items-center justify-center bg-[#F1F5F9] text-sm text-[#475569]">
        Đang tải dữ liệu...
      </main>
    );
  }

  if (!ctrl.sessionUser || !ctrl.deviceKeys) {
    return (
      <AuthScreen
        pendingKeySetupUser={ctrl.pendingKeySetupUser}
        onAuthenticated={ctrl.handleAuthenticated}
      />
    );
  }

  const selectedMessage =
    ctrl.activeMessages.find((m) => m.msgId === selectedMsgId) ??
    ctrl.activeMessages[ctrl.activeMessages.length - 1] ??
    null;

  return (
    <div
      className={`h-full w-full flex overflow-hidden relative bg-[#F1F5F9] text-[#0F172A] ${
        dragTarget ? 'select-none cursor-col-resize' : ''
      }`}
    >
      <ChatSidebar
        visibleOnMobile={!ctrl.activePeerId}
        widthPx={sidebarWidth}
        searchQuery={ctrl.searchQuery}
        onSearchChange={ctrl.setSearchQuery}
        users={ctrl.users}
        activePeerId={ctrl.activePeerId}
        lastMessageByPeer={ctrl.lastMessageByPeer}
        unreadByPeer={ctrl.unreadByPeer}
        onSelectPeer={(peer) => {
          ctrl.handleSelectPeer(peer);
          setSelectedMsgId(null);
          setSecurityOpen(false);
        }}
        onOpenMenu={() => setMenuOpen(true)}
      />

      <div
        role="separator"
        aria-orientation="vertical"
        aria-label="Kéo để chỉnh độ rộng danh sách trò chuyện"
        title="Kéo để chỉnh độ rộng"
        onPointerDown={(e) => {
          e.preventDefault();
          setDragTarget('sidebar');
        }}
        onDoubleClick={() => setSidebarWidth(DEFAULT_SIDEBAR_WIDTH)}
        className="hidden md:block w-1.5 shrink-0 cursor-col-resize bg-slate-200/70 hover:bg-[#0F766E]/60 active:bg-[#0F766E] transition-colors"
      />

      <ChatThread
        visibleOnMobile={Boolean(ctrl.activePeerId)}
        activePeer={ctrl.activePeer}
        messages={ctrl.activeMessages}
        selectedMsgId={selectedMessage?.msgId ?? null}
        encryptionEnabled={ctrl.encryptionEnabled}
        showKeyChangeWarning={Boolean(ctrl.activePeer && ctrl.keyChangedPeers[ctrl.activePeer.id])}
        blockedTamperCount={ctrl.activePeer ? (ctrl.blockedTamperByPeer[ctrl.activePeer.id] ?? 0) : 0}
        sendError={ctrl.sendError}
        sending={ctrl.sending}
        onAckKeyChange={() => {
          if (ctrl.activePeer) {
            void ctrl.handleAckKeyChange(ctrl.activePeer);
          }
        }}
        onDismissTamperAlert={() => {
          if (ctrl.activePeer) {
            ctrl.handleDismissTamperAlert(ctrl.activePeer.id);
          }
        }}
        onRecallMessage={ctrl.handleRecallMessage}
        onClearConversation={ctrl.handleClearConversation}
        onMobileBack={ctrl.handleClearActivePeer}
        onOpenSecurity={(msgId) => {
          if (msgId) {
            setSelectedMsgId(msgId);
          }
          setSecurityOpen(true);
        }}
        onSendMessage={async (text) => {
          const sentId = await ctrl.handleSendMessage(text);
          if (sentId) {
            setSelectedMsgId(sentId);
          }
        }}
      />

      {securityOpen && ctrl.activePeer && (
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="Kéo để chỉnh độ rộng ngăn thông tin bảo mật"
          title="Kéo để chỉnh độ rộng"
          onPointerDown={(e) => {
            e.preventDefault();
            setDragTarget('drawer');
          }}
          onDoubleClick={() => setDrawerWidth(DEFAULT_DRAWER_WIDTH)}
          className="hidden md:block w-1.5 shrink-0 cursor-col-resize bg-slate-200/70 hover:bg-[#0F766E]/60 active:bg-[#0F766E] transition-colors"
        />
      )}

      <SecurityDrawer
        open={securityOpen}
        widthPx={drawerWidth}
        activePeer={ctrl.activePeer}
        activeSuite={ctrl.activeSuite}
        selectedMessage={selectedMessage}
        onClose={() => setSecurityOpen(false)}
      />

      <SettingsDrawer
        open={menuOpen}
        username={ctrl.sessionUser.username}
        activeSuite={ctrl.activeSuite}
        encryptionEnabled={ctrl.encryptionEnabled}
        telemetryCount={ctrl.telemetry.length}
        onClose={() => setMenuOpen(false)}
        onChangeSuite={(suite) => ctrl.setActiveSuite(suite)}
        onChangeEncryptionEnabled={(enabled) => ctrl.setEncryptionEnabled(enabled)}
        onExportCsv={ctrl.handleExportCsv}
        onExportJson={ctrl.handleExportJson}
        onResetKeys={ctrl.handleResetKeys}
        onLogout={async () => {
          setMenuOpen(false);
          setSecurityOpen(false);
          await ctrl.handleLogout();
        }}
      />
    </div>
  );
}

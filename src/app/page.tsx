'use client';

import React, { useState } from 'react';
import { AuthScreen } from '@/features/auth/AuthScreen';
import { ChatSidebar } from '@/features/chat/ChatSidebar';
import { ChatThread } from '@/features/chat/ChatThread';
import { useChatController } from '@/features/chat/useChatController';
import { SecurityDrawer } from '@/features/security-drawer/SecurityDrawer';
import { SettingsDrawer } from '@/features/settings-menu/SettingsDrawer';

export default function HomePage() {
  const ctrl = useChatController();
  const [menuOpen, setMenuOpen] = useState(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [selectedMsgId, setSelectedMsgId] = useState<string | null>(null);

  if (ctrl.booting) {
    return (
      <main className="h-full w-full flex items-center justify-center bg-[#0B141A] text-sm text-[#8696A0]">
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
    <div className="h-full w-full flex overflow-hidden relative bg-[#0B141A]">
      <ChatSidebar
        visibleOnMobile={!ctrl.activePeerId}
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

      <SecurityDrawer
        open={securityOpen}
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

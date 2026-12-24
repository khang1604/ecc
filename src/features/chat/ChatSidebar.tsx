'use client';

import React from 'react';
import { Menu, Search } from 'lucide-react';
import type { DirectoryUser } from '@/features/chat/api-client';
import { formatShortTime, getAvatarStyle } from '@/features/shared/helpers';
import type { DecryptedMessageItem } from '@/lib/crypto/types';

interface ChatSidebarProps {
  visibleOnMobile: boolean;
  widthPx: number;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  users: DirectoryUser[];
  activePeerId: string | null;
  lastMessageByPeer: Record<string, DecryptedMessageItem | undefined>;
  unreadByPeer: Record<string, number>;
  onSelectPeer: (peer: DirectoryUser) => void;
  onOpenMenu: () => void;
}

export function ChatSidebar({
  visibleOnMobile,
  widthPx,
  searchQuery,
  onSearchChange,
  users,
  activePeerId,
  lastMessageByPeer,
  unreadByPeer,
  onSelectPeer,
  onOpenMenu,
}: ChatSidebarProps) {
  return (
    <aside
      style={{ '--sidebar-w': `${widthPx}px` } as React.CSSProperties}
      className={`${
        visibleOnMobile ? 'flex' : 'hidden md:flex'
      } w-full md:w-[var(--sidebar-w)] shrink-0 h-full flex-col bg-[#111B21] border-r border-[#8696A0]/15`}
    >
      <div className="h-14 px-3 flex items-center gap-2 shrink-0 border-b border-[#8696A0]/15">
        <button
          type="button"
          onClick={onOpenMenu}
          className="focus-ring cursor-pointer w-11 h-11 rounded-full flex items-center justify-center shrink-0 text-[#8696A0] hover:bg-[#202C33]"
          aria-label="Mở menu cài đặt"
          title="Cài đặt"
        >
          <Menu className="w-5 h-5" aria-hidden="true" />
        </button>

        <div className="relative flex-1 min-w-0">
          <Search
            className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none text-[#8696A0]"
            aria-hidden="true"
          />
          <label htmlFor="search-users" className="sr-only">
            Tìm kiếm người dùng
          </label>
          <input
            id="search-users"
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Tìm kiếm người dùng..."
            className="focus-ring w-full pl-9 pr-3 py-2 min-h-[40px] rounded-full text-xs sm:text-sm bg-[#202C33] text-[#E9EDEF] placeholder:text-[#8696A0]"
          />
        </div>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-[#8696A0]/10" role="list" aria-label="Danh sách cuộc trò chuyện">
        {users.length === 0 ? (
          <p className="p-6 text-center text-xs text-[#8696A0]">
            Chưa có người dùng phù hợp. Hãy tạo thêm một tài khoản khác để bắt đầu nhắn tin.
          </p>
        ) : (
          users.map((peer) => {
            const avatar = getAvatarStyle(peer.username);
            const isActive = peer.id === activePeerId;
            const lastMsg = lastMessageByPeer[peer.id];
            const unread = unreadByPeer[peer.id] ?? 0;

            return (
              <button
                key={peer.id}
                type="button"
                role="listitem"
                onClick={() => onSelectPeer(peer)}
                className={`focus-ring w-full px-3.5 py-3 flex items-center gap-3 text-left transition-colors cursor-pointer ${
                  isActive ? 'bg-[#2A3942]' : 'hover:bg-[#202C33]'
                }`}
              >
                <div className="relative shrink-0">
                  <div
                    className="w-11 h-11 rounded-full flex items-center justify-center text-xs font-semibold text-white"
                    style={{ backgroundColor: avatar.backgroundColor }}
                  >
                    {avatar.initials}
                  </div>
                  {peer.online && (
                    <span
                      className="w-3 h-3 rounded-full absolute right-0 bottom-0 border-2 border-[#111B21] bg-[#00A884]"
                      aria-hidden="true"
                    />
                  )}
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium truncate text-[#E9EDEF]">
                      {peer.username}
                    </span>
                    <span className="text-[11px] shrink-0 text-[#8696A0]">
                      {lastMsg ? formatShortTime(lastMsg.sentAt) : peer.online ? 'Trực tuyến' : 'Ngoại tuyến'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 mt-0.5">
                    <span className="text-xs truncate text-[#8696A0]">
                      {lastMsg ? lastMsg.text : 'Bấm để bắt đầu trò chuyện'}
                    </span>
                    {unread > 0 && (
                      <span className="min-w-[20px] h-5 px-1.5 rounded-full text-[11px] font-semibold flex items-center justify-center shrink-0 bg-[#00A884] text-[#0B141A]">
                        {unread}
                      </span>
                    )}
                  </div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </aside>
  );
}

import { NextRequest } from 'next/server';
import { requireAuth } from '@/lib/server/auth';
import { pollIncomingMessagesAndReceipts } from '@/lib/server/db/messages-repo';
import { touchUserLastSeen } from '@/lib/server/db/users-repo';
import { jsendError } from '@/lib/server/jsend';

export const dynamic = 'force-dynamic';
export const maxDuration = 300;

const POLL_INTERVAL_MS = 1200;
const HEARTBEAT_EVERY_TICKS = 12;
const STREAM_MAX_LIFETIME_MS = 260_000;

function formatSseFrame(event: string, data: unknown, id?: number): string {
  const idLine = id !== undefined ? `id: ${id}\n` : '';
  return `${idLine}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth) {
    return jsendError('UNAUTHORIZED', 'Authentication required', 401);
  }

  const lastEventHeader = req.headers.get('last-event-id');
  const afterSeqQuery = req.nextUrl.searchParams.get('afterSeq') ?? '0';
  const parsedCursor = Number(lastEventHeader ?? afterSeqQuery);
  let cursorSeq = Number.isFinite(parsedCursor) ? Math.max(0, parsedCursor) : 0;
  let lastAckSignature = '';
  let lastActiveSignature: string | null = null;

  const encoder = new TextEncoder();
  let closed = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let maxLifetimeTimer: ReturnType<typeof setTimeout> | null = null;
  let tickCount = 0;

  const cleanup = () => {
    closed = true;
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (maxLifetimeTimer) {
      clearTimeout(maxLifetimeTimer);
      maxLifetimeTimer = null;
    }
  };

  req.signal.addEventListener('abort', cleanup, { once: true });

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const enqueue = (text: string) => {
        if (!closed) {
          controller.enqueue(encoder.encode(text));
        }
      };

      maxLifetimeTimer = setTimeout(() => {
        cleanup();
        try {
          controller.close();
        } catch {
          // Stream already closed by peer
        }
      }, STREAM_MAX_LIFETIME_MS);

      const pump = async () => {
        if (closed) {
          return;
        }
        try {
          const { incoming, deliveredIds, activeIds } = await pollIncomingMessagesAndReceipts({
            userId: auth.userId,
            afterSeq: cursorSeq,
            limit: 50,
          });
          for (const msg of incoming) {
            const seq = Number(msg.seq);
            if (seq > cursorSeq) {
              cursorSeq = seq;
            }
            enqueue(formatSseFrame('message', msg, seq));
          }
          if (deliveredIds.length > 0) {
            const sig = deliveredIds.join(',');
            if (sig !== lastAckSignature) {
              lastAckSignature = sig;
              enqueue(formatSseFrame('ack', { messageIds: deliveredIds }));
            }
          }
          const activeSig = activeIds.join(',');
          if (lastActiveSignature !== null && activeSig !== lastActiveSignature) {
            enqueue(formatSseFrame('sync', { activeIds }));
          }
          lastActiveSignature = activeSig;
          tickCount += 1;
          if (tickCount % HEARTBEAT_EVERY_TICKS === 1) {
            await touchUserLastSeen(auth.userId);
            enqueue(formatSseFrame('heartbeat', { ts: Date.now() }));
          }
        } catch {
          enqueue(formatSseFrame('heartbeat', { ts: Date.now() }));
        }

        if (!closed) {
          pollTimer = setTimeout(() => {
            void pump();
          }, POLL_INTERVAL_MS);
        }
      };

      void pump();
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    },
  });
}

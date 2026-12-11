import http from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { e2eeEnvelopeSchema, MAX_ENVELOPE_BYTES } from '@/lib/protocol/schemas';

const PORT = Number(process.env.WS_BENCH_PORT ?? 4001);
const socketsByUser = new Map<string, WebSocket>();
let acceptedUpgrades = 0;
let peakActiveSockets = 0;
let relayedCount = 0;
let malformedCount = 0;
const startedAtMs = Date.now();

function buildMetricsPayload() {
  const mem = process.memoryUsage();
  return {
    success: true,
    data: {
      acceptedUpgrades,
      activeOpenSockets: socketsByUser.size,
      peakActiveSockets,
      relayedCount,
      malformedCount,
      rssMb: Number((mem.rss / (1024 * 1024)).toFixed(2)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(2)),
      uptimeSec: Number(((Date.now() - startedAtMs) / 1000).toFixed(2)),
    },
  };
}

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/metrics') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(buildMetricsPayload()));
    return;
  }
  res.writeHead(404);
  res.end();
});

const wss = new WebSocketServer({
  server,
  maxPayload: MAX_ENVELOPE_BYTES,
});

wss.on('connection', (ws, req) => {
  acceptedUpgrades += 1;
  const headerUser = req.headers['x-user-id'];
  const headerUserId = Array.isArray(headerUser) ? headerUser[0] : headerUser;
  const url = new URL(req.url ?? '/', `http://localhost:${PORT}`);
  const userId = headerUserId ?? url.searchParams.get('userId') ?? '';
  if (userId) {
    socketsByUser.set(userId, ws);
    if (socketsByUser.size > peakActiveSockets) {
      peakActiveSockets = socketsByUser.size;
    }
  }

  ws.on('message', (rawData) => {
    try {
      const parsedJson: unknown = JSON.parse(rawData.toString('utf8'));
      const result = e2eeEnvelopeSchema.safeParse(parsedJson);
      if (!result.success) {
        malformedCount += 1;
        ws.send(JSON.stringify({ type: 'error', code: 'MALFORMED_ENVELOPE' }));
        return;
      }
      relayedCount += 1;
      if (result.data.recipientId !== result.data.senderId) {
        const target = socketsByUser.get(result.data.recipientId);
        if (target && target.readyState === WebSocket.OPEN) {
          target.send(JSON.stringify({ type: 'envelope', payload: result.data }));
        }
      }
      ws.send(JSON.stringify({ type: 'ack', msgId: result.data.msgId }));
    } catch {
      malformedCount += 1;
      ws.send(JSON.stringify({ type: 'error', code: 'INVALID_JSON' }));
    }
  });

  ws.on('close', () => {
    if (userId && socketsByUser.get(userId) === ws) {
      socketsByUser.delete(userId);
    }
  });
});

server.listen(PORT, '127.0.0.1', 4096, () => {
  console.info(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      event: 'WS_BENCH_RELAY_STARTED',
      port: PORT,
    }),
  );
});

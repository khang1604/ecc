import http from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { e2eeEnvelopeSchema, MAX_ENVELOPE_BYTES } from '@/lib/protocol/schemas';

const PORT = Number(process.env.WS_BENCH_PORT ?? 4001);
const socketsByUser = new Map<string, WebSocket>();
let relayedCount = 0;

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        success: true,
        data: { activeSockets: socketsByUser.size, relayedCount },
      }),
    );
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
  const url = new URL(req.url ?? '/', `http://localhost:${PORT}`);
  const userId = url.searchParams.get('userId') ?? '';
  if (userId) {
    socketsByUser.set(userId, ws);
  }

  ws.on('message', (rawData) => {
    try {
      const parsedJson: unknown = JSON.parse(rawData.toString('utf8'));
      const result = e2eeEnvelopeSchema.safeParse(parsedJson);
      if (!result.success) {
        ws.send(JSON.stringify({ type: 'error', code: 'MALFORMED_ENVELOPE' }));
        return;
      }
      relayedCount += 1;
      const target = socketsByUser.get(result.data.recipientId);
      const wirePacket = JSON.stringify({ type: 'envelope', payload: result.data });
      if (target && target.readyState === WebSocket.OPEN) {
        target.send(wirePacket);
      }
      ws.send(JSON.stringify({ type: 'ack', msgId: result.data.msgId }));
    } catch {
      ws.send(JSON.stringify({ type: 'error', code: 'INVALID_JSON' }));
    }
  });

  ws.on('close', () => {
    if (userId && socketsByUser.get(userId) === ws) {
      socketsByUser.delete(userId);
    }
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.info(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      event: 'WS_BENCH_RELAY_STARTED',
      port: PORT,
    }),
  );
});

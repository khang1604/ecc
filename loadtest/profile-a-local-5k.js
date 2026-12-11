import ws from 'k6/ws';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const socketErrors = new Counter('socket_errors');
const malformedMessages = new Counter('malformed_messages');
const messageRoundTrip = new Trend('message_round_trip_time', true);

export const options = {
  stages: [
    { duration: '1m', target: 1000 },
    { duration: '1m', target: 2500 },
    { duration: '1m', target: 5000 },
    { duration: '5m', target: 5000 },
    { duration: '1m', target: 0 },
  ],
  thresholds: {
    ws_connecting: ['p(95)<1000'],
    message_round_trip_time: ['avg<18', 'p(95)<250', 'p(99)<500'],
    socket_errors: ['count == 0'],
    malformed_messages: ['count == 0'],
  },
};

function makeUuid(vu, iter) {
  const a = String(vu).padStart(8, '0').slice(-8);
  const b = String(iter).padStart(12, '0').slice(-12);
  return `${a}-1111-4111-8111-${b}`;
}

export default function () {
  const userId = makeUuid(__VU, 0);
  const targetUrl = __ENV.WS_TARGET_URL || `ws://127.0.0.1:4001/?userId=${userId}`;

  const response = ws.connect(targetUrl, {}, function (socket) {
    let sentAtMs = 0;

    socket.on('open', () => {
      sentAtMs = Date.now();
      const envelope = {
        v: 1,
        suite: 'ECC-25519-CHACHA-v1',
        msgId: makeUuid(__VU, __ITER + 1),
        senderId: userId,
        recipientId: userId,
        senderIkSignPub: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        senderIkDhPub: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        ephPub: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
        spkId: 1,
        opkId: null,
        iv: 'DDDDDDDDDDDDDDDD',
        ciphertext: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
        authTag: 'FFFFFFFFFFFFFFFFFFFFFF==',
        sig: 'GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG==',
        sentAt: new Date().toISOString(),
      };
      socket.send(JSON.stringify(envelope));
    });

    socket.on('message', (data) => {
      try {
        const parsed = JSON.parse(data);
        if (parsed.type === 'ack' && sentAtMs > 0) {
          messageRoundTrip.add(Date.now() - sentAtMs);
          socket.close();
        } else if (parsed.type === 'error') {
          malformedMessages.add(1);
          socket.close();
        }
      } catch {
        malformedMessages.add(1);
        socket.close();
      }
    });

    socket.on('error', () => {
      socketErrors.add(1);
      socket.close();
    });

    socket.setTimeout(() => {
      socket.close();
    }, 5000);
  });

  const ok = check(response, { 'WebSocket upgraded (101)': (r) => r && r.status === 101 });
  if (!ok) {
    socketErrors.add(1);
  }
}

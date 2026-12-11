import ws from 'k6/ws';
import { check, sleep } from 'k6';
import { SharedArray } from 'k6/data';
import { Counter, Trend } from 'k6/metrics';

const socketErrors = new Counter('socket_errors');
const malformedMessages = new Counter('malformed_messages');
const messageRoundTrip = new Trend('message_round_trip_time', true);

const SEND_INTERVAL_MS = Number(__ENV.SEND_INTERVAL_MS || 400);
const VU_HOLD_MS = Number(__ENV.VU_HOLD_MS || 95000);

function makeUuid(partA, partB) {
  const a = String(partA).padStart(8, '0').slice(-8);
  const b = String(partB).padStart(12, '0').slice(-12);
  return `${a}-1111-4111-8111-${b}`;
}

const PREBUILT_ENVELOPES = new SharedArray('e2ee_envelopes', function () {
  const createdAt = new Date().toISOString();
  const items = [];
  for (let i = 1; i <= 200; i += 1) {
    const msgId = makeUuid(9000, i);
    const peerUuid = makeUuid(1000, i);
    const raw = JSON.stringify({
      v: 1,
      suite: 'ECC-25519-CHACHA-v1',
      msgId,
      senderId: peerUuid,
      recipientId: peerUuid,
      senderIkSignPub: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      senderIkDhPub: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      ephPub: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
      spkId: 1,
      opkId: null,
      iv: 'DDDDDDDDDDDDDDDD',
      ciphertext: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
      authTag: 'FFFFFFFFFFFFFFFFFFFFFF==',
      sig: 'GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG==',
      sentAt: createdAt,
    });
    items.push({ msgId, raw });
  }
  return items;
});

export const options = {
  stages: [
    { duration: '20s', target: 1000 },
    { duration: '20s', target: 2500 },
    { duration: '30s', target: 5000 },
    { duration: '45s', target: 5000 },
    { duration: '15s', target: 0 },
  ],
  thresholds: {
    ws_connecting: ['p(95)<1000'],
    message_round_trip_time: ['avg<18', 'p(95)<250', 'p(99)<500'],
    socket_errors: ['count == 0'],
    malformed_messages: ['count == 0'],
  },
};

export default function () {
  const userId = makeUuid(__VU, __ITER + 1);
  const targetUrl = __ENV.WS_TARGET_URL || 'ws://127.0.0.1:4001/';
  let idx = __VU % PREBUILT_ENVELOPES.length;

  const response = ws.connect(
    targetUrl,
    { headers: { 'x-user-id': userId }, tags: { name: 'ws_relay' } },
    function (socket) {
      const sentAtByMsgId = {};

      const sendNext = () => {
        const item = PREBUILT_ENVELOPES[idx];
        idx = (idx + 1) % PREBUILT_ENVELOPES.length;
        sentAtByMsgId[item.msgId] = Date.now();
        socket.send(item.raw);
      };

      socket.on('open', () => {
        sendNext();
        socket.setInterval(sendNext, SEND_INTERVAL_MS);
      });

      socket.on('message', (data) => {
        try {
          const parsed = JSON.parse(data);
          if (parsed.type === 'ack') {
            const sentAt = sentAtByMsgId[parsed.msgId];
            if (sentAt !== undefined) {
              messageRoundTrip.add(Date.now() - sentAt);
              delete sentAtByMsgId[parsed.msgId];
            }
          } else if (parsed.type === 'error') {
            malformedMessages.add(1);
          }
        } catch {
          malformedMessages.add(1);
        }
      });

      socket.on('error', () => {
        socketErrors.add(1);
        socket.close();
      });

      socket.setTimeout(() => {
        socket.close();
      }, VU_HOLD_MS);
    },
  );

  const ok = check(response, { 'WebSocket upgraded (101)': (r) => r && r.status === 101 });
  if (!ok) {
    socketErrors.add(1);
    sleep(0.5);
  }
}

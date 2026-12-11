import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';

const socketErrors = new Counter('socket_errors');

export const options = {
  stages: [
    { duration: '20s', target: 20 },
    { duration: '40s', target: 40 },
    { duration: '20s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<400'],
    socket_errors: ['count == 0'],
  },
};

export default function () {
  const baseUrl = __ENV.TARGET_URL || 'http://127.0.0.1:3000';
  const res = http.get(`${baseUrl}/api/v1/health`);
  const ok = check(res, {
    'health returned 200': (r) => r.status === 200,
    'health is JSend success': (r) => {
      try {
        return JSON.parse(r.body).success === true;
      } catch {
        return false;
      }
    },
  });
  if (!ok) {
    socketErrors.add(1);
  }
  sleep(1);
}

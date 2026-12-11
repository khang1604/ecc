import { createRouter } from '@vercel/config';

const router = createRouter();

router.header('/api/v1/(.*)', [
  { key: 'Cache-Control', value: 'no-store, no-cache, must-revalidate' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
]);

export default router.getConfig();

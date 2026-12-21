import { z } from 'zod';

export const CIPHER_SUITES = ['ECC-25519-CHACHA-v1', 'ECC-P256-AESGCM-v1'] as const;
export type CipherSuiteId = (typeof CIPHER_SUITES)[number];
export const PLAINTEXT_DEMO_SUITE = 'PLAIN-DEMO-v1' as const;
export type WireSuiteId = CipherSuiteId | typeof PLAINTEXT_DEMO_SUITE;

export const MAX_HTTP_BODY_BYTES = 1_048_576; // 1 MB hard cap
export const MAX_ENVELOPE_BYTES = 65_536; // 64 KB E2EE frame cap
export const MAX_PAGE_LIMIT = 100;

export const cipherSuiteSchema = z.enum(CIPHER_SUITES);

export const usernameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z0-9_]{3,32}$/, 'Username must be 3-32 lowercase alphanumeric or underscore characters');

export const passwordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters')
  .max(128, 'Password must not exceed 128 characters');

const base64StringSchema = z.string().min(12).max(16_384);
const uuidSchema = z.string().uuid();

export const oneTimePrekeyItemSchema = z.object({
  opkId: z.number().int().nonnegative().max(2_147_483_647),
  pubKey: base64StringSchema,
});

export const suiteKeyBundleUploadSchema = z.object({
  cipherSuite: cipherSuiteSchema,
  ikSignPub: base64StringSchema,
  ikDhPub: base64StringSchema,
  spkId: z.number().int().nonnegative().max(2_147_483_647),
  spkPub: base64StringSchema,
  spkSig: base64StringSchema,
  oneTimePrekeys: z.array(oneTimePrekeyItemSchema).min(1).max(100),
});

export type SuiteKeyBundleUpload = z.infer<typeof suiteKeyBundleUploadSchema>;

function hasDualSuites(bundles: readonly SuiteKeyBundleUpload[]): boolean {
  const suites = new Set(bundles.map((b) => b.cipherSuite));
  return suites.has('ECC-25519-CHACHA-v1') && suites.has('ECC-P256-AESGCM-v1');
}

export const registerRequestSchema = z.object({
  username: usernameSchema,
  password: passwordSchema,
  bundles: z
    .array(suiteKeyBundleUploadSchema)
    .length(2)
    .refine(hasDualSuites, 'Both Curve25519 and NIST P-256 key bundles are required'),
});

export type RegisterRequest = z.infer<typeof registerRequestSchema>;

export const loginRequestSchema = z.object({
  username: usernameSchema,
  password: passwordSchema,
});

export type LoginRequest = z.infer<typeof loginRequestSchema>;

export const keyResetRequestSchema = z.object({
  bundles: z
    .array(suiteKeyBundleUploadSchema)
    .length(2)
    .refine(hasDualSuites, 'Both Curve25519 and NIST P-256 key bundles are required'),
});

export type KeyResetRequest = z.infer<typeof keyResetRequestSchema>;

export const prekeyRefillRequestSchema = z.object({
  cipherSuite: cipherSuiteSchema,
  oneTimePrekeys: z.array(oneTimePrekeyItemSchema).min(1).max(100),
});

export type PrekeyRefillRequest = z.infer<typeof prekeyRefillRequestSchema>;

export const e2eeEnvelopeSchema = z.object({
  v: z.literal(1),
  suite: cipherSuiteSchema,
  msgId: uuidSchema,
  senderId: uuidSchema,
  recipientId: uuidSchema,
  senderIkSignPub: base64StringSchema,
  senderIkDhPub: base64StringSchema,
  ephPub: base64StringSchema,
  spkId: z.number().int().nonnegative(),
  opkId: z.number().int().nonnegative().nullable(),
  iv: z.string().min(16).max(64),
  ciphertext: z.string().min(1).max(48_000),
  authTag: z.string().min(16).max(64),
  sig: z.string().min(64).max(512),
  sentAt: z.string().datetime(),
});

export type E2eeEnvelope = z.infer<typeof e2eeEnvelopeSchema>;

export const plaintextDemoEnvelopeSchema = z.object({
  v: z.literal(1),
  suite: z.literal(PLAINTEXT_DEMO_SUITE),
  msgId: uuidSchema,
  senderId: uuidSchema,
  recipientId: uuidSchema,
  plaintext: z.string().min(1).max(4000),
  sentAt: z.string().datetime(),
});

export type PlaintextDemoEnvelope = z.infer<typeof plaintextDemoEnvelopeSchema>;

export const wireMessageEnvelopeSchema = z.union([e2eeEnvelopeSchema, plaintextDemoEnvelopeSchema]);
export type WireMessageEnvelope = z.infer<typeof wireMessageEnvelopeSchema>;

export function isPlaintextDemoEnvelope(
  envelope: WireMessageEnvelope,
): envelope is PlaintextDemoEnvelope {
  return envelope.suite === PLAINTEXT_DEMO_SUITE;
}

export const ackMessageRequestSchema = z.object({
  messageIds: z.array(uuidSchema).min(1).max(MAX_PAGE_LIMIT),
});

export type AckMessageRequest = z.infer<typeof ackMessageRequestSchema>;

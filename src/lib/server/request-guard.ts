import { NextRequest } from 'next/server';
import { MAX_HTTP_BODY_BYTES } from '@/lib/protocol/schemas';

export type BoundedJsonResult =
  | { ok: true; data: unknown }
  | { ok: false; status: number; code: string; message: string };

/**
 * Reads an HTTP JSON body while enforcing a strict maximum byte limit to prevent memory DoS.
 */
export async function readBoundedJsonBody(
  req: NextRequest | Request,
  maxBytes: number = MAX_HTTP_BODY_BYTES,
): Promise<BoundedJsonResult> {
  const declaredLen = req.headers.get('content-length');
  if (declaredLen !== null) {
    const parsedLen = Number(declaredLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Request payload exceeds allowed size limit',
      };
    }
  }

  if (!req.body) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_BODY',
      message: 'Empty JSON body',
    };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return {
          ok: false,
          status: 413,
          code: 'PAYLOAD_TOO_LARGE',
          message: 'Request payload exceeds allowed size limit',
        };
      }
      chunks.push(value);
    }
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_BODY',
      message: 'Failed reading request stream',
    };
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(merged));
    return { ok: true, data: parsed };
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_JSON',
      message: 'Malformed JSON body',
    };
  }
}

export function getClientIp(req: NextRequest | Request): string {
  const forwarded = req.headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) {
      return first.slice(0, 64);
    }
  }
  const realIp = req.headers.get('x-real-ip');
  return realIp ? realIp.trim().slice(0, 64) : 'unknown';
}

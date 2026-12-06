import { createHmac, timingSafeEqual } from 'node:crypto';

/** How far a request's timestamp may be from this clock (docs/WEBHOOKS.md: refuse a replay). */
export const MAX_SKEW_SECONDS = 5 * 60;

/**
 * Verifies a ShellSetu webhook request as docs/WEBHOOKS.md specifies:
 * `X-WebSSH-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + raw body)>`, compared in constant time, and
 * a timestamp no more than five minutes from this clock. `body` must be the raw bytes, before any JSON parsing.
 */
export function verifySignature(options: {
  secret: string;
  timestamp: string | undefined;
  signature: string | undefined;
  body: Buffer;
  nowSeconds?: number;
}): boolean {
  const { secret, timestamp, signature, body } = options;
  if (!timestamp || !/^[0-9]{1,12}$/.test(timestamp)) return false;
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(timestamp)) > MAX_SKEW_SECONDS) return false;
  const hex = signature?.startsWith('sha256=') ? signature.slice('sha256='.length) : '';
  if (!/^[0-9a-f]{64}$/.test(hex)) return false;
  const expected = createHmac('sha256', secret)
    .update(`${timestamp}.`)
    .update(body)
    .digest();
  return timingSafeEqual(Buffer.from(hex, 'hex'), expected);
}

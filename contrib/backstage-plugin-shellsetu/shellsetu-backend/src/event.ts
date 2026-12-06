/** One ShellSetu event (docs/WEBHOOKS.md, "Events"), checked. Unknown fields are kept as sent. */
export interface ShellSetuEvent {
  v: 1;
  type: string;
  id: string;
  time: string;
  session?: Record<string, unknown> & { id: string };
  certificate?: Record<string, unknown>;
}

/** The types kept; others are answered 204 and ignored, as the document asks. */
export const KEPT_TYPES = new Set(['session.opened', 'session.closed', 'certificate.issued']);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const SERIAL = /^(0|[1-9][0-9]{0,19})$/;

/**
 * Checks an event's shape: `v` 1, `id` 32 lowercase hex, `type` a short string, `time` an RFC 3339 time, and, for
 * the kept types, a `session` with a string `id` (at most 64) or a `certificate` object. Returns why it is refused.
 */
export function checkEvent(body: unknown): { event?: ShellSetuEvent; problem?: string } {
  if (!isObject(body)) return { problem: 'not a JSON object' };
  const { v, id, type, time, session, certificate } = body;
  if (v !== 1) return { problem: 'v is not 1' };
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) return { problem: 'id is not 32 hex characters' };
  if (typeof type !== 'string' || type.length === 0 || type.length > 64) return { problem: 'type is not a short string' };
  if (typeof time !== 'string' || time.length > 40 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(time) || Number.isNaN(Date.parse(time))) {
    return { problem: 'time is not an RFC 3339 time' };
  }
  if (type.startsWith('session.') && KEPT_TYPES.has(type)) {
    if (!isObject(session) || typeof session.id !== 'string' || session.id.length === 0 || session.id.length > 64) {
      return { problem: 'session.id is missing or not a string of at most 64 characters' };
    }
    const cert = session.certificate;
    if (cert !== undefined && (!isObject(cert) || (cert.serial !== undefined && (typeof cert.serial !== 'string' || !SERIAL.test(cert.serial))))) {
      return { problem: 'session.certificate is malformed' };
    }
  }
  if (type === 'certificate.issued') {
    if (!isObject(certificate) || (certificate.serial !== undefined && (typeof certificate.serial !== 'string' || !SERIAL.test(certificate.serial)))) {
      return { problem: 'certificate is missing or malformed' };
    }
  }
  return { event: body as unknown as ShellSetuEvent };
}

/** A session put together from its events. */
export interface SessionRow extends Record<string, unknown> {
  id: string;
  state: 'open' | 'closed';
}

/**
 * The session as its two events describe it, whatever order they arrived in: the opened event's fields, overlaid by
 * the closed event's (which carry the end, the reason and the bytes).
 */
export function mergeSession(opened: Record<string, unknown> | undefined, closed: Record<string, unknown> | undefined): SessionRow {
  const merged = { ...(opened ?? {}), ...(closed ?? {}) } as Record<string, unknown>;
  const target = { ...((opened?.target as object) ?? {}), ...((closed?.target as object) ?? {}) };
  return { ...merged, target, id: String(merged.id), state: closed ? 'closed' : 'open' };
}

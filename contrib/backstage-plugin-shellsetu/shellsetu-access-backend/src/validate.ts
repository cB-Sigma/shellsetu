/**
 * The relay's requests, checked field by field against docs/access-service.openapi.yaml (1.6.0). Anything that does
 * not fit is a malformed request (400); fields this version does not know are ignored, as the API requires.
 */

export interface PersonRequest {
  email: string;
  clientAddress: string;
}

export interface AuthorizeRequest extends PersonRequest {
  targetId: string;
}

export interface OpenSessionRequest extends AuthorizeRequest {
  sessionId: string;
  relayInstance: string;
  /** 22 when the relay sent none. */
  port: number;
  certificateSerial?: string;
  certificateFingerprint?: string;
  certificateVerified?: true;
  /** Only the kinds this version knows; another value is ignored. */
  clientKind?: 'cli' | 'agent';
}

export interface ClosedSession {
  sessionId: string;
  reason: string;
  bytesToServer: number;
  bytesToBrowser: number;
}

export interface HeartbeatRequest {
  relayInstance: string;
  open: string[];
  closed: ClosedSession[];
}

const CLIENT_ADDRESS = /^[0-9a-fA-F:.]{1,45}$/;
const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RELAY_INSTANCE = /^[A-Za-z0-9._:-]{1,128}$/;
const SERIAL = /^(0|[1-9][0-9]{0,19})$/;
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
// The reasons of 1.6.0 are CLIENT_CLOSED, SERVER_CLOSED, DISCONNECTED, TIMEOUT, RELAY_SHUTDOWN and ERROR; a later one is
// kept as sent rather than refused, so that a newer relay's heartbeat is still answered.
const REASON = /^[A-Z_]{1,32}$/;
const MAX_LIST = 500;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isText(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

/** A whole number of bytes, as the relay counts them. */
function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/** White space, or a control character (C0 or DEL). */
function hasControlOrSpace(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0)!;
    if (code <= 0x20 || code === 0x7f || /\s/.test(char)) return true;
  }
  return false;
}

export function personRequest(body: unknown): PersonRequest | undefined {
  if (!isObject(body)) return undefined;
  const { email, clientAddress } = body;
  // The relay's user claim: no control characters or white space. Whether it is an e-mail address that names
  // someone is decided by the rule (an address without exactly one @ names nobody: IDENTITY_MISMATCH).
  if (!isText(email, 320) || hasControlOrSpace(email)) return undefined;
  if (!isText(clientAddress, 45) || !CLIENT_ADDRESS.test(clientAddress)) return undefined;
  return { email, clientAddress };
}

export function authorizeRequest(body: unknown): AuthorizeRequest | undefined {
  const person = personRequest(body);
  if (!person || !isObject(body) || !isText(body.targetId, 128)) return undefined;
  return { ...person, targetId: body.targetId };
}

export function openSessionRequest(body: unknown): OpenSessionRequest | undefined {
  const asked = authorizeRequest(body);
  if (!asked || !isObject(body)) return undefined;
  const { sessionId, relayInstance, port, certificateSerial, certificateFingerprint, certificateVerified, clientKind } = body;
  if (typeof sessionId !== 'string' || !SESSION_ID.test(sessionId)) return undefined;
  if (typeof relayInstance !== 'string' || !RELAY_INSTANCE.test(relayInstance)) return undefined;
  if (port !== undefined && !(typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535)) return undefined;
  const request: OpenSessionRequest = { ...asked, sessionId, relayInstance, port: (port as number | undefined) ?? 22 };
  if (certificateSerial !== undefined) {
    if (typeof certificateSerial !== 'string' || !SERIAL.test(certificateSerial) || BigInt(certificateSerial) > 18446744073709551615n) {
      return undefined;
    }
    request.certificateSerial = certificateSerial;
  }
  if (certificateFingerprint !== undefined) {
    if (typeof certificateFingerprint !== 'string' || !FINGERPRINT.test(certificateFingerprint)) return undefined;
    request.certificateFingerprint = certificateFingerprint;
  }
  if (certificateVerified !== undefined) {
    if (certificateVerified !== true) return undefined;
    request.certificateVerified = true;
  }
  if (clientKind === 'cli' || clientKind === 'agent') request.clientKind = clientKind;
  return request;
}

export function heartbeatRequest(body: unknown): HeartbeatRequest | undefined {
  if (!isObject(body)) return undefined;
  const { relayInstance, open, closed } = body;
  if (typeof relayInstance !== 'string' || !RELAY_INSTANCE.test(relayInstance)) return undefined;
  if (!Array.isArray(open) || open.length > MAX_LIST || !open.every(id => typeof id === 'string' && SESSION_ID.test(id))) return undefined;
  if (!Array.isArray(closed) || closed.length > MAX_LIST) return undefined;
  const ended: ClosedSession[] = [];
  for (const item of closed) {
    if (!isObject(item)) return undefined;
    const { sessionId, reason, bytesToServer, bytesToBrowser } = item;
    if (typeof sessionId !== 'string' || !SESSION_ID.test(sessionId)) return undefined;
    if (typeof reason !== 'string' || !REASON.test(reason)) return undefined;
    if (!isCount(bytesToServer) || !isCount(bytesToBrowser)) return undefined;
    ended.push({ sessionId, reason, bytesToServer, bytesToBrowser });
  }
  return { relayInstance, open: open as string[], closed: ended };
}

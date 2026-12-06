import { BackstageCredentials, BackstageUserPrincipal, HttpAuthService, LoggerService, PermissionsService } from '@backstage/backend-plugin-api';
import { AuthorizeResult } from '@backstage/plugin-permission-common';
import express from 'express';
import Router from 'express-promise-router';
import { checkEvent, KEPT_TYPES } from './event';
import { sessionsReadPermission } from './permissions';
import { verifySignature } from './signature';
import { EventStore, MAX_PAGE } from './store';

/** The shortest webhook secret the relay accepts (docs/WEBHOOKS.md). */
export const MIN_SECRET_LENGTH = 32;

/** Logs a warning at most once a minute, with how many were held back. */
export function throttled(logger: LoggerService, everyMs = 60_000, now: () => number = Date.now) {
  let last = -Infinity;
  let held = 0;
  return (message: string) => {
    const at = now();
    if (at - last < everyMs) {
      held++;
      return;
    }
    logger.warn(held > 0 ? `${message} (${held} more since the last warning)` : message);
    last = at;
    held = 0;
  };
}

export interface RouterOptions {
  store: EventStore;
  /** The webhook secret, trimmed; undefined or too short answers every event 503. */
  secret: string | undefined;
  httpAuth: HttpAuthService;
  permissions: PermissionsService;
  /** permission.enabled: with the permission framework, readAll also needs the permission. */
  permissionsEnabled: boolean;
  /** shellsetu.readAll.users: user references allowed to read everyone's records (canonical, lower case). */
  readAllUsers: string[];
  /** The reader's e-mail address (their catalog User's spec.profile.email), for "own sessions only". */
  emailOf: (credentials: BackstageCredentials<BackstageUserPrincipal>) => Promise<string | undefined>;
  logger: LoggerService;
}

function pageOf(query: express.Request['query']) {
  const number = (value: unknown, fallback: number) => (typeof value === 'string' && /^[0-9]{1,6}$/.test(value) ? Number(value) : fallback);
  const serial = typeof query.serial === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(query.serial) ? query.serial : undefined;
  return { limit: Math.min(Math.max(number(query.limit, 25), 1), MAX_PAGE), offset: number(query.offset, 0), serial };
}

export async function createRouter(options: RouterOptions): Promise<express.Router> {
  const { store, secret, httpAuth, permissions, permissionsEnabled, readAllUsers, emailOf, logger } = options;
  const router = Router();
  const warnRefused = throttled(logger);

  // The relay's webhook (docs/WEBHOOKS.md). The signature is over the raw body, so it is read unparsed.
  router.post('/events', express.raw({ type: () => true, limit: '1mb' }), async (req, res) => {
    if (!secret || secret.length < MIN_SECRET_LENGTH) {
      res.status(503).json({ error: 'not configured' });
      return;
    }
    const body: Buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (!verifySignature({ secret, timestamp: req.header('x-webssh-timestamp'), signature: req.header('x-webssh-signature'), body })) {
      warnRefused('ShellSetu event refused: bad signature or timestamp');
      res.status(401).json({ error: 'signature' });
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(body.toString('utf8'));
    } catch {
      res.status(400).json({ error: 'json' });
      return;
    }
    const { event, problem } = checkEvent(parsed);
    if (!event) {
      res.status(400).json({ error: problem });
      return;
    }
    if (!KEPT_TYPES.has(event.type)) {
      // "Ignore types you do not know" (docs/WEBHOOKS.md): accepted, not kept.
      res.status(204).end();
      return;
    }
    const added = await store.add(event);
    if (added === 'conflict') {
      logger.warn('ShellSetu event refused: an event with this id was already received with another body', { eventId: event.id });
      res.status(409).json({ error: 'conflict' });
      return;
    }
    res.status(204).end();
  });

  /**
   * Signed-in users only. Everyone's records for a reader named in shellsetu.readAll.users (which an allow-all policy
   * cannot grant) who, with the permission framework on, also holds shellsetu.sessions.read; else only the reader's
   * own. Groups are not accepted: this plugin has no trust settings to decide a membership by, and the sign-in
   * token's ownership references include groups a user merely claims in their own catalog record.
   */
  async function scope(req: express.Request): Promise<{ onlyUser?: string; nobody?: true }> {
    const credentials = await httpAuth.credentials(req, { allow: ['user'] });
    if (readAllUsers.includes(credentials.principal.userEntityRef.toLocaleLowerCase('en-US'))) {
      if (!permissionsEnabled) return {};
      const [decision] = await permissions.authorize([{ permission: sessionsReadPermission }], { credentials });
      if (decision.result === AuthorizeResult.ALLOW) return {};
    }
    // Someone without an e-mail address in the catalog sees nothing.
    const email = await emailOf(credentials);
    return email ? { onlyUser: email } : { nobody: true };
  }

  router.get('/sessions', async (req, res) => {
    const { onlyUser, nobody } = await scope(req);
    if (nobody) {
      res.json({ items: [], total: 0, scope: 'own' });
      return;
    }
    res.json({ ...(await store.sessions({ ...pageOf(req.query), onlyUser })), scope: onlyUser === undefined ? 'all' : 'own' });
  });

  router.get('/certificates', async (req, res) => {
    const { onlyUser, nobody } = await scope(req);
    if (nobody) {
      res.json({ items: [], total: 0, scope: 'own' });
      return;
    }
    res.json({ ...(await store.certificates({ ...pageOf(req.query), onlyUser })), scope: onlyUser === undefined ? 'all' : 'own' });
  });

  router.use((error: Error, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    if (error.name === 'AuthenticationError') {
      res.status(401).json({ error: 'unauthorized' });
      return;
    }
    if (error.name === 'NotAllowedError') {
      res.status(403).json({ error: 'not allowed' });
      return;
    }
    const status = (error as { status?: unknown }).status;
    if (status === 413) {
      res.status(413).json({ error: 'too large' });
      return;
    }
    logger.error('ShellSetu request failed', error);
    res.status(503).json({ error: 'unavailable' });
  });

  return router;
}

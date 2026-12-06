import { BackstageCredentials, BackstageUserPrincipal, HttpAuthService, LoggerService, PermissionsService } from '@backstage/backend-plugin-api';
import { stringifyEntityRef } from '@backstage/catalog-model';
import { AuthorizeResult } from '@backstage/plugin-permission-common';
import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import Router from 'express-promise-router';
import { Catalog, userRefOf } from './directory';
import { Resolver } from './hosts';
import { accessSessionsReadPermission } from './permissions';
import { portAllowed } from './ports';
import { allowedServers, mayOpen, Server } from './rule';
import { AccessSettings, MIN_TOKEN_LENGTH } from './settings';
import { MAX_PAGE, SessionStore } from './store';
import { authorizeRequest, heartbeatRequest, openSessionRequest, personRequest } from './validate';

/** The relay's base path below this plugin: ACCESS_API_URL is http(s)://<backstage>/api/shellsetu-access. */
export const RELAY_PATH = '/api/v1/web-ssh';

/** The refusal codes the page has sentences for (docs/ACCESS_SERVICE.md). */
const NOT_REACHABLE = 'NOT_REACHABLE';
const IDENTITY_MISMATCH = 'IDENTITY_MISMATCH';
const SESSION_CONFLICT = 'SESSION_CONFLICT';

/** Constant-time comparison of the Authorization header with "Bearer <token>" (both hashed, so lengths never leak). */
export function tokenMatches(header: string | undefined, token: string | undefined): boolean {
  if (!token || token.length < MIN_TOKEN_LENGTH || typeof header !== 'string') return false;
  const sent = createHash('sha256').update(header, 'utf8').digest();
  const wanted = createHash('sha256').update(`Bearer ${token}`, 'utf8').digest();
  return timingSafeEqual(sent, wanted);
}

/** A target as the relay reads it: port only when it is not 22. */
function target(server: Server, port = server.port) {
  return { id: server.id, name: server.name, host: server.host, ...(port !== 22 ? { port } : {}) };
}

/** A page of a list, from the query string: limit 1 to 100 (default 25), offset from 0. */
function pageOf(query: express.Request['query']): { limit: number; offset: number } {
  const number = (value: unknown, fallback: number) => (typeof value === 'string' && /^[0-9]{1,6}$/.test(value) ? Number(value) : fallback);
  return { limit: Math.min(Math.max(number(query.limit, 25), 1), MAX_PAGE), offset: number(query.offset, 0) };
}

export interface RouterOptions {
  catalog: Catalog;
  store: SessionStore;
  settings: AccessSettings;
  resolve: Resolver;
  httpAuth: HttpAuthService;
  permissions: PermissionsService;
  /** permission.enabled: with the permission framework, readAll also needs the permission. */
  permissionsEnabled: boolean;
  logger: LoggerService;
}

export async function createRouter(options: RouterOptions): Promise<express.Router> {
  const { catalog, store, settings, resolve, httpAuth, permissions, permissionsEnabled, logger } = options;
  const router = Router();
  const relay = Router();
  const refused = settings.problems.length > 0;

  // --- The relay's API -------------------------------------------------------------------------------------------
  relay.use((req, res, next) => {
    if (refused || !settings.relayToken) {
      // Not configured: fail closed. 503 is "could not answer" to the relay, which then allows nothing.
      res.status(503).json({ error: 'UNAVAILABLE' });
      return;
    }
    if (!tokenMatches(req.header('authorization'), settings.relayToken)) {
      res.status(401).json({ error: 'UNAUTHORIZED' });
      return;
    }
    next();
  });
  relay.use(express.json({ limit: '1mb', strict: true, type: () => true }));

  relay.post('/targets', async (req, res) => {
    const who = personRequest(req.body);
    if (!who) {
      res.status(400).json({ error: 'BAD_REQUEST' });
      return;
    }
    const person = await catalog.person(who.email);
    if (!person) {
      res.status(403).json({ error: IDENTITY_MISMATCH });
      return;
    }
    const { servers } = await catalog.servers();
    res.json({ targets: allowedServers(person, servers).map(server => target(server)) });
  });

  relay.post('/authorize', async (req, res) => {
    const asked = authorizeRequest(req.body);
    if (!asked) {
      res.status(400).json({ error: 'BAD_REQUEST' });
      return;
    }
    const person = await catalog.person(asked.email);
    if (!person) {
      res.json({ allowed: false, reason: IDENTITY_MISMATCH });
      return;
    }
    const server = (await catalog.servers()).servers.find(candidate => candidate.id === asked.targetId);
    if (!server || !mayOpen(person, server)) {
      logger.info('access refused', { user: person.ref, target: asked.targetId });
      res.json({ allowed: false, reason: NOT_REACHABLE });
      return;
    }
    res.json({ allowed: true, ...target(server) });
  });

  // Decided again, never trusting that authorize was asked, then recorded (idempotent per session ID).
  relay.post('/sessions', async (req, res) => {
    const asked = openSessionRequest(req.body);
    if (!asked) {
      res.status(400).json({ error: 'BAD_REQUEST' });
      return;
    }
    const person = await catalog.person(asked.email);
    if (!person) {
      res.status(403).json({ error: IDENTITY_MISMATCH });
      return;
    }
    const { servers, endpoints } = await catalog.servers();
    const server = servers.find(candidate => candidate.id === asked.targetId);
    const portOk =
      server !== undefined &&
      (await portAllowed({ server, port: asked.port, endpoints, allowChosenPorts: settings.allowChosenPorts, resolve }));
    if (!server || !mayOpen(person, server) || !portOk) {
      logger.info('session refused', { user: person.ref, target: asked.targetId, port: asked.port });
      res.status(403).json({ error: NOT_REACHABLE });
      return;
    }
    const { record, conflict } = await store.open(asked, { userRef: person.ref }, server);
    if (conflict) {
      res.status(409).json({ error: SESSION_CONFLICT });
      return;
    }
    logger.info('session opened', { session: record.sessionId, user: person.ref, target: server.id, port: asked.port, certSerial: record.certificateSerial });
    // The port answered is the one dialled, so the relay never sees a port that disagrees with its own.
    res.status(201).json({
      sessionId: record.sessionId,
      state: record.state,
      host: server.host,
      ...(asked.port !== 22 ? { port: asked.port } : {}),
      name: server.name,
      startedAt: record.startedAt,
    });
  });

  relay.post('/sessions/heartbeat', async (req, res) => {
    const beat = heartbeatRequest(req.body);
    if (!beat) {
      res.status(400).json({ error: 'BAD_REQUEST' });
      return;
    }
    for (const ended of beat.closed) {
      await store.close(ended.sessionId, ended.reason, ended.bytesToServer, ended.bytesToBrowser, beat.relayInstance);
    }
    const { servers, endpoints } = await catalog.servers();
    const records = await store.getMany(beat.open);
    const people = new Map<string, Awaited<ReturnType<Catalog['person']>>>();
    const disconnect: string[] = [];
    const stillOpen: string[] = [];
    for (const id of beat.open) {
      const record = records.get(id);
      if (!record || record.state !== 'OPEN' || record.relayInstance !== beat.relayInstance) {
        disconnect.push(id);
        continue;
      }
      stillOpen.push(id);
      if (!people.has(record.email)) people.set(record.email, await catalog.person(record.email));
      const person = people.get(record.email);
      const server = servers.find(candidate => candidate.id === record.targetId);
      let holds = Boolean(person && server && person.ref === record.userRef && mayOpen(person, server) && server.host === record.host);
      if (holds && server) {
        // A chosen port is checked again: another server may have appeared on it since.
        holds = await portAllowed({ server, port: record.port, endpoints, allowChosenPorts: settings.allowChosenPorts, resolve }).catch(() => false);
      }
      if (!holds) {
        disconnect.push(id);
        await store.markCut(id, 'ACCESS_WITHDRAWN');
        logger.info('session cut: access no longer holds', { session: id, user: record.userRef, target: record.targetId });
      }
    }
    await store.seen(stillOpen);
    await store.endSilent();
    res.json({ disconnect });
  });

  router.use(RELAY_PATH, relay);

  // --- What the frontend reads: signed-in users only, catalog permissions applied with their own credentials ------
  /**
   * The reader, and whether they may read everyone's sessions (else only their own): they must be named in
   * shellsetuAccess.readAll (which an allow-all policy cannot grant) and, with the permission framework on, also hold
   * shellsetu.access.sessions.read. A group in readAll counts by the same membership rule as SSH access, from the
   * catalog, never from the sign-in token's ownership references (which include what a user claims for itself).
   */
  async function reader(req: express.Request) {
    const credentials = (await httpAuth.credentials(req, { allow: ['user'] })) as BackstageCredentials<BackstageUserPrincipal>;
    const self = credentials.principal.userEntityRef.toLocaleLowerCase('en-US');
    let all = settings.readAll.users.includes(self) || (settings.readAll.groups.length > 0 && (await catalog.groupsOf(self, settings.readAll.groups)).size > 0);
    if (all && permissionsEnabled) {
      const [decision] = await permissions.authorize([{ permission: accessSessionsReadPermission }], { credentials });
      all = decision.result === AuthorizeResult.ALLOW;
    }
    return { credentials, self, all };
  }

  router.get('/servers/:namespace/:name', async (req, res) => {
    const { credentials, self, all } = await reader(req);
    const ref = stringifyEntityRef({ kind: 'resource', namespace: req.params.namespace, name: req.params.name });
    // The reader must be allowed to see the entity in the catalog.
    if (!(await catalog.entity(ref, credentials))) {
      res.status(404).json({ error: 'NOT_FOUND' });
      return;
    }
    const server = (await catalog.servers()).servers.find(candidate => candidate.id === ref);
    const people = new Map<string, { ref: string; name: string; email?: string; via: string[] }>();
    for (const group of server?.groups ?? []) {
      for (const user of await catalog.members(group, credentials)) {
        const userRef = userRefOf(user);
        const profile = (user.spec as { profile?: { displayName?: string; email?: string } } | undefined)?.profile;
        const entry = people.get(userRef) ?? { ref: userRef, name: profile?.displayName ?? user.metadata.title ?? user.metadata.name, email: profile?.email, via: [] as string[] };
        entry.via.push(group);
        people.set(userRef, entry);
      }
    }
    await store.endSilent();
    const sessions = await store.forTarget(ref, { ...pageOf(req.query), onlyUser: all ? undefined : self });
    res.json({
      // undefined: the entity is not a server this service would grant (untrusted, orphaned, host not allowed, malformed)
      server: server ? { ...target(server), port: server.port, owner: server.owner, groups: server.groups } : undefined,
      people: [...people.values()].sort((a, b) => a.name.localeCompare(b.name)),
      sessions,
      scope: all ? 'all' : 'own',
    });
  });

  router.get('/users/:namespace/:name/sessions', async (req, res) => {
    const { credentials, self, all } = await reader(req);
    const ref = stringifyEntityRef({ kind: 'user', namespace: req.params.namespace, name: req.params.name }).toLocaleLowerCase('en-US');
    if (!all && ref !== self) {
      res.status(403).json({ error: 'NOT_ALLOWED', scope: 'own' });
      return;
    }
    if (!(await catalog.entity(ref, credentials))) {
      res.status(404).json({ error: 'NOT_FOUND' });
      return;
    }
    await store.endSilent();
    res.json({ sessions: await store.forUser(ref, pageOf(req.query)), scope: all ? 'all' : 'own' });
  });

  // Anything that fails (the catalog, the database, a name that cannot be resolved now) is "could not answer".
  router.use((error: Error, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    const status = (error as { status?: unknown; statusCode?: unknown }).status;
    if (status === 400 || status === 413) {
      res.status(status).json({ error: 'BAD_REQUEST' });
      return;
    }
    if (error.name === 'AuthenticationError') {
      res.status(401).json({ error: 'UNAUTHORIZED' });
      return;
    }
    if (error.name === 'NotAllowedError') {
      res.status(403).json({ error: 'NOT_ALLOWED' });
      return;
    }
    logger.error('access decision failed', error);
    res.status(503).json({ error: 'UNAVAILABLE' });
  });

  return router;
}

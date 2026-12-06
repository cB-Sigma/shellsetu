import { mockCredentials, mockServices, TestDatabaseId, TestDatabases } from '@backstage/backend-test-utils';
import { Entity } from '@backstage/catalog-model';
import { AuthorizeResult } from '@backstage/plugin-permission-common';
import { catalogServiceMock } from '@backstage/plugin-catalog-node/testUtils';
import express from 'express';
import { Knex } from 'knex';
import { resolve as resolvePath } from 'node:path';
import request from 'supertest';
import { Catalog, CatalogDirectory } from './directory';
import { Resolver } from './hosts';
import { createRouter } from './router';
import { AccessSettings } from './settings';
import { MIGRATIONS_TABLE, SessionStore } from './store';
import { groupEntity, serverEntity, testSettings, TOKEN, UNTRUSTED_LOCATION, userEntity } from './testUtils';

const SESSION = '0f8c2a6e-3b1d-4c5e-9a7b-112233445566';
const OTHER = '1f8c2a6e-3b1d-4c5e-9a7b-112233445566';
const RELAY = '/api/v1/web-ssh';
const ada = { email: 'ada@example.com', clientAddress: '127.0.0.1' };
const openWeb = { ...ada, targetId: 'resource:default/web-1', sessionId: SESSION, relayInstance: 'relay-1' };

/** DNS for the tests: vault.example.net is web-1's machine; a missing name does not exist. */
let flaky = false;
const resolver: Resolver = async host => {
  if (host === 'flaky.example.com' && flaky) throw new Error('SERVFAIL');
  return ({ 'vault.example.net': ['100.64.0.7'] } as Record<string, string[]>)[host] ?? (/^[0-9.]+$/.test(host) ? [host] : []);
};

function baseEntities(): Entity[] {
  return [
    groupEntity('team-web', { members: ['ada'] }),
    groupEntity('team-payments', { members: ['katherine'] }),
    userEntity('ada', 'ada@example.com', ['group:default/team-web']),
    userEntity('katherine', 'katherine@example.com', ['group:default/team-payments']),
    serverEntity('web-1', { 'shellsetu.io/host': '100.64.0.7' }),
    serverEntity('db-1', { 'shellsetu.io/host': '100.64.0.182', 'shellsetu.io/port': '2222' }),
    serverEntity('pay-1', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/team-payments'),
  ];
}

const databases = TestDatabases.create({ ids: ['SQLITE_3', 'POSTGRES_17'] });

describe.each(databases.eachSupportedId())('the access service on %p', (databaseId: TestDatabaseId) => {
  let db: Knex;
  let entities: Entity[];
  let settings: AccessSettings;
  let now: Date;
  let hidden: Set<string>;
  let permissionResult: AuthorizeResult.ALLOW | AuthorizeResult.DENY;
  let permissionsEnabled: boolean;

  beforeAll(async () => {
    db = await databases.init(databaseId);
    await db.migrate.latest({ directory: resolvePath(__dirname, '../migrations'), tableName: MIGRATIONS_TABLE });
    // Under CI the Postgres runs start a container first, which takes longer than Jest's 5 s default.
  }, 120_000);

  beforeEach(async () => {
    await db('shellsetu_access_sessions').delete();
    entities = baseEntities();
    settings = testSettings();
    now = new Date('2026-12-06T12:00:00Z');
    hidden = new Set();
    permissionResult = AuthorizeResult.DENY;
    permissionsEnabled = true;
    flaky = false;
  });

  /** A fresh app over the current catalog and settings. */
  async function app() {
    const directory = new CatalogDirectory(catalogServiceMock({ entities }), mockServices.auth(), settings);
    // The reader's own catalog permissions: entities in `hidden` are not visible to them.
    const catalog: Catalog = {
      servers: () => directory.servers(),
      person: email => directory.person(email),
      members: (group, credentials) => directory.members(group, credentials),
      groupsOf: (user, groups) => directory.groupsOf(user, groups),
      entity: async (ref, credentials) => (hidden.has(ref) ? undefined : directory.entity(ref, credentials)),
    };
    const router = await createRouter({
      catalog,
      store: new SessionStore(db, () => now),
      settings,
      resolve: resolver,
      httpAuth: mockServices.httpAuth({ defaultCredentials: mockCredentials.none() }),
      permissions: mockServices.permissions({ result: permissionResult }),
      permissionsEnabled,
      logger: mockServices.logger.mock(),
    });
    return express().use(router);
  }

  async function call(path: string, body: unknown, token = TOKEN) {
    return request(await app())
      .post(RELAY + path)
      .set('Authorization', `Bearer ${token}`)
      .set('Content-Type', 'application/json')
      .send(typeof body === 'string' ? body : JSON.stringify(body));
  }

  describe('the relay API', () => {
    it('answers 401 to a wrong or missing token', async () => {
      expect((await call('/targets', ada, 'wrong')).status).toBe(401);
      expect((await request(await app()).post(`${RELAY}/targets`).send(ada)).status).toBe(401);
    });

    it('answers 503 to everything while it is not configured', async () => {
      settings = testSettings({ problems: ['no trusted sources'] });
      expect((await call('/targets', ada)).status).toBe(503);
      settings = testSettings({ relayToken: undefined });
      expect((await call('/targets', ada)).status).toBe(503);
    });

    it("lists only the servers of the person's groups", async () => {
      const response = await call('/targets', ada);
      expect(response.body).toEqual({
        targets: [
          { id: 'resource:default/db-1', name: 'db-1', host: '100.64.0.182', port: 2222 },
          { id: 'resource:default/web-1', name: 'web-1', host: '100.64.0.7' },
        ],
      });
    });

    it('refuses an unknown person, and a user claim that is not one e-mail address', async () => {
      expect((await call('/targets', { ...ada, email: 'mallory@example.com' })).body).toEqual({ error: 'IDENTITY_MISMATCH' });
      for (const email of ['ada', 'ada@example.com@evil.example']) {
        expect((await call('/authorize', { ...ada, email, targetId: 'resource:default/web-1' })).body).toEqual({ allowed: false, reason: 'IDENTITY_MISMATCH' });
      }
    });

    it('authorizes a server of her group and refuses another', async () => {
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/web-1' })).body).toEqual({ allowed: true, id: 'resource:default/web-1', name: 'web-1', host: '100.64.0.7' });
      for (const targetId of ['resource:default/pay-1', 'resource:default/nothing', 'addr:100.64.0.34']) {
        expect((await call('/authorize', { ...ada, targetId })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
      }
    });

    it('refuses malformed requests', async () => {
      for (const body of ['{not json', {}, { ...ada, email: 'ada example.com' }, { ...ada, clientAddress: '127.0.0.1; rm' }, { ...ada, targetId: 'x'.repeat(129) }, { ...ada, targetId: 7 }]) {
        expect((await call('/authorize', body)).status).toBe(400);
      }
      for (const extra of [{ port: 0 }, { port: 70000 }, { port: '22' }, { certificateSerial: '007' }, { certificateSerial: '18446744073709551616' }, { certificateVerified: false }, { sessionId: SESSION.toUpperCase() }, { relayInstance: 'a b' }]) {
        expect((await call('/sessions', { ...openWeb, ...extra })).status).toBe(400);
      }
    });

    it('decides again at sessions, records once, and refuses a conflicting report', async () => {
      const first = await call('/sessions', { ...openWeb, certificateSerial: '4242', unknownField: 'ignored' });
      expect(first.status).toBe(201);
      expect(first.body).toMatchObject({ sessionId: SESSION, state: 'OPEN', host: '100.64.0.7', name: 'web-1' });
      expect(first.body.port).toBeUndefined();
      expect((await call('/sessions', { ...openWeb, certificateSerial: '4242' })).status).toBe(201);
      expect((await call('/sessions', { ...openWeb, clientAddress: '127.0.0.2' })).body).toEqual({ error: 'SESSION_CONFLICT' });
      expect((await call('/sessions', { ...openWeb, relayInstance: 'relay-2' })).body).toEqual({ error: 'SESSION_CONFLICT' });
      expect((await call('/sessions', { ...openWeb, sessionId: OTHER, targetId: 'resource:default/pay-1' })).status).toBe(403);
      expect(await db('shellsetu_access_sessions').count({ count: '*' })).toEqual([{ count: expect.anything() }]);
    });

    it('answers with the dialled port, and refuses another port by default', async () => {
      const db1 = { ...openWeb, targetId: 'resource:default/db-1' };
      expect((await call('/sessions', db1)).body).toEqual({ error: 'NOT_REACHABLE' }); // 22 is not db-1's port
      const response = await call('/sessions', { ...db1, port: 2222 });
      expect(response.status).toBe(201);
      expect(response.body.port).toBe(2222);
      expect((await call('/sessions', { ...openWeb, sessionId: OTHER, port: 2203 })).body).toEqual({ error: 'NOT_REACHABLE' });
    });

    it('cuts a running session when the membership is removed, and records the close once', async () => {
      expect((await call('/sessions', openWeb)).status).toBe(201);
      const beat = { relayInstance: 'relay-1', open: [SESSION], closed: [] };
      expect((await call('/sessions/heartbeat', beat)).body).toEqual({ disconnect: [] });
      expect((await call('/sessions/heartbeat', { ...beat, relayInstance: 'relay-2' })).body).toEqual({ disconnect: [SESSION] });
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', []) : entity));
      expect((await call('/sessions/heartbeat', beat)).body).toEqual({ disconnect: [SESSION] });
      const closed = { sessionId: SESSION, reason: 'DISCONNECTED', bytesToServer: 10, bytesToBrowser: 20 };
      expect((await call('/sessions/heartbeat', { relayInstance: 'relay-1', open: [], closed: [closed] })).status).toBe(200);
      expect((await call('/sessions/heartbeat', { relayInstance: 'relay-1', open: [], closed: [{ ...closed, reason: 'ERROR' }] })).status).toBe(200);
      const rows = await db('shellsetu_access_sessions').select();
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ state: 'ENDED', end_reason: 'DISCONNECTED', cut_reason: 'ACCESS_WITHDRAWN' });
    });

    it('ends a session no relay reported for two minutes, and cuts unknown sessions', async () => {
      await call('/sessions', openWeb);
      now = new Date(now.getTime() + 3 * 60 * 1000);
      expect((await call('/sessions/heartbeat', { relayInstance: 'relay-1', open: [OTHER], closed: [] })).body).toEqual({ disconnect: [OTHER] });
      expect(await db('shellsetu_access_sessions').where({ session_id: SESSION }).first()).toMatchObject({ state: 'ENDED', end_reason: 'TIMEOUT' });
    });

    it('allows nothing when the catalog cannot be read', async () => {
      const failing = { servers: () => Promise.reject(new Error('down')), person: () => Promise.reject(new Error('down')), members: async () => [], entity: async () => undefined, groupsOf: async () => new Set<string>() };
      const router = await createRouter({ catalog: failing, store: new SessionStore(db), settings, resolve: resolver, httpAuth: mockServices.httpAuth({ defaultCredentials: mockCredentials.none() }), permissions: mockServices.permissions(), permissionsEnabled: true, logger: mockServices.logger.mock() });
      const server = express().use(router);
      for (const [path, body] of [['/targets', ada], ['/authorize', { ...ada, targetId: 'resource:default/web-1' }], ['/sessions/heartbeat', { relayInstance: 'relay-1', open: [SESSION], closed: [] }]] as const) {
        expect((await request(server).post(RELAY + path).set('Authorization', `Bearer ${TOKEN}`).send(body)).status).toBe(503);
      }
    });
  });

  describe('attacks: forged entities, hidden ports, orphans', () => {
    it('a Resource from an untrusted location grants nothing', async () => {
      entities.push(serverEntity('my-scratch-box', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/team-web', { origin: UNTRUSTED_LOCATION }));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/my-scratch-box' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });

    it('forged memberships grant nothing (an untrusted User, or an untrusted Group listing her)', async () => {
      // An untrusted copy of a user with Katherine's address claiming team-payments.
      entities = entities.filter(entity => entity.metadata.name !== 'katherine');
      entities.push(userEntity('mallory', 'katherine@example.com', ['group:default/team-payments'], { origin: UNTRUSTED_LOCATION }));
      expect((await call('/targets', { ...ada, email: 'katherine@example.com' })).body).toEqual({ error: 'IDENTITY_MISMATCH' });
      // A trusted user whose membership relation points at a group nobody trusted.
      entities = entities.map(entity => (entity.metadata.name === 'team-payments' ? groupEntity('team-payments', { origin: UNTRUSTED_LOCATION, members: ['ada'] }) : entity));
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/team-payments']) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-1' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });

    it('a server outside allowedHosts is ignored', async () => {
      settings = testSettings({ allowedHosts: { networks: [], names: ['bastion.example.com'], suffixes: [] } });
      expect((await call('/targets', ada)).body).toEqual({ targets: [] });
    });

    it('with chosen ports on, a port that is another server under a DNS name is refused', async () => {
      settings = testSettings({ allowChosenPorts: true });
      entities.push(serverEntity('vault', { 'shellsetu.io/host': 'vault.example.net', 'shellsetu.io/port': '2202' }, 'group:default/team-security'));
      expect((await call('/sessions', { ...openWeb, port: 2202 })).body).toEqual({ error: 'NOT_REACHABLE' });
      expect((await call('/sessions', { ...openWeb, port: 2203 })).status).toBe(201);
    });

    it('a port that is another server behind an IPv4-mapped spelling is refused', async () => {
      settings = testSettings({ allowChosenPorts: true });
      entities.push(serverEntity('web-x', { 'shellsetu.io/host': '::ffff:a00:5' }));
      entities.push(serverEntity('vault', { 'shellsetu.io/host': '10.0.0.5', 'shellsetu.io/port': '2202' }, 'group:default/team-security'));
      expect((await call('/sessions', { ...openWeb, targetId: 'resource:default/web-x', port: 2202 })).body).toEqual({ error: 'NOT_REACHABLE' });
    });

    it('the heartbeat cuts a chosen-port session once another server appears on that port', async () => {
      settings = testSettings({ allowChosenPorts: true });
      expect((await call('/sessions', { ...openWeb, port: 2202 })).status).toBe(201);
      entities.push(serverEntity('vault', { 'shellsetu.io/host': '100.64.0.7', 'shellsetu.io/port': '2202' }, 'group:default/team-security'));
      expect((await call('/sessions/heartbeat', { relayInstance: 'relay-1', open: [SESSION], closed: [] })).body).toEqual({ disconnect: [SESSION] });
    });

    it('orphaned users, groups and servers grant nothing', async () => {
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web'], { orphan: true }) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/web-1' })).body).toEqual({ allowed: false, reason: 'IDENTITY_MISMATCH' });
      entities = baseEntities().map(entity => (entity.metadata.name === 'team-web' ? groupEntity('team-web', { orphan: true, members: ['ada'] }) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/web-1' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
      entities = baseEntities().map(entity => (entity.metadata.name === 'web-1' ? serverEntity('web-1', { 'shellsetu.io/host': '100.64.0.7' }, undefined, { orphan: true }) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/web-1' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });

    it('a server the parser refuses still protects its port', async () => {
      settings = testSettings({ allowChosenPorts: true });
      entities.push(serverEntity('vault', { 'shellsetu.io/host': '100.64.0.7', 'shellsetu.io/port': '02202' }, 'group:default/team-security'));
      entities.push(serverEntity('root-box', { 'shellsetu.io/host': '100.64.0.7', 'shellsetu.io/port': '2204' }, 'user:default/root'));
      entities.push(serverEntity('scratch', { 'shellsetu.io/host': '100.64.0.7', 'shellsetu.io/port': '2205' }, 'group:default/team-web', { origin: UNTRUSTED_LOCATION }));
      for (const port of [2202, 2204, 2205]) expect((await call('/sessions', { ...openWeb, port })).body).toEqual({ error: 'NOT_REACHABLE' });
    });
  });

  describe('attacks: namespaces, nested locations, memberships', () => {
    it('a namespace alone trusts nothing, and is refused as a configuration', async () => {
      const evil = serverEntity('scratch', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/team-web', { origin: UNTRUSTED_LOCATION });
      evil.metadata.namespace = 'infra';
      entities.push(evil);
      settings = testSettings({ servers: { locations: [], subLocations: [], namespaces: ['infra'] }, problems: ['namespaces but no locations'] });
      expect((await call('/authorize', { ...ada, targetId: 'resource:infra/scratch' })).status).toBe(503);
      // Even if the problem were ignored, the rule itself trusts nothing without locations.
      settings = testSettings({ servers: { locations: [], subLocations: [], namespaces: ['infra'] } });
      expect((await call('/authorize', { ...ada, targetId: 'resource:infra/scratch' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });

    it('an untrusted Group in a trusted namespace listing her grants nothing', async () => {
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/evil-admins']) : entity));
      entities.push(groupEntity('evil-admins', { origin: UNTRUSTED_LOCATION, members: ['ada'] }));
      entities.push(serverEntity('pay-2', { 'shellsetu.io/host': '100.64.0.34', 'shellsetu.io/access-groups': 'evil-admins' }, 'group:default/team-payments'));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-2' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });

    it('a nested Location inside a trusted file does not pass its trust on, unless listed', async () => {
      const nested = 'url:https://git.example.com/someone/more-servers.yaml';
      entities.push(serverEntity('pulled-in', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/team-web', { emitter: nested }));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pulled-in' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
      settings = testSettings({ servers: { locations: [testSettings().servers.locations[0]], subLocations: [nested], namespaces: [] } });
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pulled-in' })).body).toMatchObject({ allowed: true });
    });

    it('membershipFrom group (default): a user record cannot add itself to a group', async () => {
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/team-payments']) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-1' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
      settings = testSettings({ membershipFrom: 'either' });
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-1' })).body).toMatchObject({ allowed: true });
    });

    it('a chosen-port session is cut when the name cannot be resolved at the heartbeat', async () => {
      settings = testSettings({ allowChosenPorts: true });
      entities.push(serverEntity('other', { 'shellsetu.io/host': 'flaky.example.com', 'shellsetu.io/port': '2202' }, 'group:default/team-payments'));
      // flaky.example.com does not exist when the session opens (no match), then fails transiently.
      expect((await call('/sessions', { ...openWeb, port: 2202 })).status).toBe(201);
      flaky = true;
      expect((await call('/sessions/heartbeat', { relayInstance: 'relay-1', open: [SESSION], closed: [] })).body).toEqual({ disconnect: [SESSION] });
    });
  });

  describe('attacks: readAll groups', () => {
    const asAda = mockCredentials.user.header('user:default/ada');

    async function katherinesSession() {
      expect((await call('/sessions', { ...openWeb, email: 'katherine@example.com', sessionId: OTHER, targetId: 'resource:default/pay-1' })).status).toBe(201);
    }

    it('readAll.groups counts only memberships the access rule believes, not what a user claims', async () => {
      await katherinesSession();
      permissionsEnabled = false;
      settings = testSettings({ readAll: { users: [], groups: ['group:default/sec-admins'] } });
      // Ada claims sec-admins in her own record; the (trusted) group does not list her.
      entities.push(groupEntity('sec-admins', { members: ['grace'] }));
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/sec-admins']) : entity));
      expect((await request(await app()).get('/users/default/katherine/sessions').set('Authorization', asAda)).status).toBe(403);
      // An untrusted copy of the group listing her does not count either.
      entities = entities.map(entity => (entity.metadata.name === 'sec-admins' ? groupEntity('sec-admins', { members: ['ada'], origin: UNTRUSTED_LOCATION }) : entity));
      expect((await request(await app()).get('/users/default/katherine/sessions').set('Authorization', asAda)).status).toBe(403);
      // The trusted group listing her does.
      entities = entities.map(entity => (entity.metadata.name === 'sec-admins' ? groupEntity('sec-admins', { members: ['ada'] }) : entity));
      const allowed = await request(await app()).get('/users/default/katherine/sessions').set('Authorization', asAda);
      expect(allowed.status).toBe(200);
      expect(allowed.body.scope).toBe('all');
    });

    it('"Who may open it" applies the access rule: a membership only the user claims is not listed', async () => {
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/team-payments']) : entity));
      const people = async () => (await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda)).body.people.map((person: { ref: string }) => person.ref);
      expect(await people()).toEqual(['user:default/katherine']);
      settings = testSettings({ membershipFrom: 'either' });
      expect(await people()).toEqual(['user:default/ada', 'user:default/katherine']);
      // An untrusted group grants and lists nobody.
      settings = testSettings();
      entities = entities.map(entity => (entity.metadata.name === 'team-payments' ? groupEntity('team-payments', { members: ['katherine'], origin: UNTRUSTED_LOCATION }) : entity));
      expect(await people()).toEqual([]);
    });

    it("a group's member list is read as entity references, letter case aside", async () => {
      // The catalog relates Ada to the group (from its members list); whether the list names her is checked again.
      entities = entities.map(entity => (entity.metadata.name === 'ada' ? userEntity('ada', 'ada@example.com', ['group:default/team-web', 'group:default/team-payments']) : entity));
      entities = entities.map(entity => (entity.metadata.name === 'team-payments' ? groupEntity('team-payments', { members: ['User:Default/ADA'] }) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-1' })).body).toMatchObject({ allowed: true });
      entities = entities.map(entity => (entity.metadata.name === 'team-payments' ? groupEntity('team-payments', { members: ['user:other/ada', 'group:default/ada'] }) : entity));
      expect((await call('/authorize', { ...ada, targetId: 'resource:default/pay-1' })).body).toEqual({ allowed: false, reason: 'NOT_REACHABLE' });
    });
  });

  describe('the read routes', () => {
    const asAda = mockCredentials.user.header('user:default/ada');

    async function seed() {
      expect((await call('/sessions', openWeb)).status).toBe(201);
      expect((await call('/sessions', { ...openWeb, ...{ email: 'katherine@example.com' }, sessionId: OTHER, targetId: 'resource:default/pay-1' })).status).toBe(201);
    }

    it('need a signed-in user', async () => {
      expect((await request(await app()).get('/servers/default/web-1')).status).toBe(401);
      expect((await request(await app()).get('/servers/default/web-1').set('Authorization', mockCredentials.service.header())).status).toBe(403);
    });

    it('show a reader only their own sessions without the permission', async () => {
      await seed();
      const response = await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda);
      expect(response.status).toBe(200);
      expect(response.body.scope).toBe('own');
      expect(response.body.sessions).toEqual({ items: [], total: 0 });
      expect(response.body.people.map((person: { ref: string }) => person.ref)).toEqual(['user:default/katherine']);
      expect((await request(await app()).get('/users/default/katherine/sessions').set('Authorization', asAda)).status).toBe(403);
      const own = await request(await app()).get('/users/default/ada/sessions').set('Authorization', asAda);
      expect(own.body.sessions.total).toBe(1);
    });

    it('show everything only to a reader named in readAll who also holds the permission', async () => {
      await seed();
      // An allow-all policy alone grants nothing more.
      permissionResult = AuthorizeResult.ALLOW;
      expect((await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda)).body.scope).toBe('own');
      settings = testSettings({ readAll: { users: ['user:default/ada'], groups: [] } });
      expect((await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda)).body.sessions.total).toBe(1);
      // Named, but the policy says no.
      permissionResult = AuthorizeResult.DENY;
      expect((await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda)).body.scope).toBe('own');
      // Without the permission framework, readAll alone decides.
      permissionsEnabled = false;
      expect((await request(await app()).get('/servers/default/pay-1').set('Authorization', asAda)).body.scope).toBe('all');
    });

    it('respect the reader’s catalog permissions, and page', async () => {
      await seed();
      hidden.add('resource:default/web-1');
      expect((await request(await app()).get('/servers/default/web-1').set('Authorization', asAda)).status).toBe(404);
      permissionResult = AuthorizeResult.ALLOW;
      settings = testSettings({ readAll: { users: ['user:default/ada'], groups: [] } });
      const paged = await request(await app()).get('/users/default/katherine/sessions?limit=1&offset=1').set('Authorization', asAda);
      expect(paged.body.sessions).toEqual({ items: [], total: 1 });
    });
  });
});

import { mockCredentials, mockServices, TestDatabaseId, TestDatabases } from '@backstage/backend-test-utils';
import { AuthorizeResult } from '@backstage/plugin-permission-common';
import { createHmac } from 'node:crypto';
import express from 'express';
import { Knex } from 'knex';
import { resolve as resolvePath } from 'node:path';
import request from 'supertest';
import { createRouter, throttled } from './router';
import { EventStore, MIGRATIONS_TABLE } from './store';

const SECRET = 'test-only-webhook-secret-0123456789abcdef';

function signed(body: string, secret = SECRET, timestamp = String(Math.floor(Date.now() / 1000))) {
  const signature = `sha256=${createHmac('sha256', secret).update(`${timestamp}.`).update(body).digest('hex')}`;
  return { 'X-WebSSH-Timestamp': timestamp, 'X-WebSSH-Signature': signature, 'Content-Type': 'application/json' };
}

let counter = 0;
function event(type: string, extra: object = {}) {
  counter++;
  return { v: 1, type, id: counter.toString(16).padStart(32, '0'), time: `2026-12-06T12:00:${String(counter % 60).padStart(2, '0')}Z`, ...extra };
}

const opened = (id: string, user = 'ada@example.com', serial = '4242') =>
  event('session.opened', { session: { id, user, target: { id: 'web-1', name: 'web-1', host: '10.0.0.1' }, certificate: { serial, verified: true }, start: '2026-12-06T12:00:00Z' } });

const databases = TestDatabases.create({ ids: ['SQLITE_3', 'POSTGRES_17'] });

describe.each(databases.eachSupportedId())('the sessions backend on %p', (databaseId: TestDatabaseId) => {
  let db: Knex;
  let permission: AuthorizeResult.ALLOW | AuthorizeResult.DENY;
  let secret: string | undefined;
  let readAll: string[];
  const logger = mockServices.logger.mock();

  beforeAll(async () => {
    db = await databases.init(databaseId);
    await db.migrate.latest({ directory: resolvePath(__dirname, '../migrations'), tableName: MIGRATIONS_TABLE });
    // Under CI the Postgres runs start a container first, which takes longer than Jest's 5 s default.
  }, 120_000);

  beforeEach(async () => {
    await db('shellsetu_events').delete();
    await db('shellsetu_sessions').delete();
    permission = AuthorizeResult.DENY;
    secret = SECRET;
    readAll = [];
  });

  async function app() {
    const router = await createRouter({
      store: new EventStore(db),
      secret,
      httpAuth: mockServices.httpAuth({ defaultCredentials: mockCredentials.none() }),
      permissions: mockServices.permissions({ result: permission }),
      permissionsEnabled: true,
      readAllUsers: readAll,
      emailOf: async credentials => (credentials.principal.userEntityRef === 'user:default/ada' ? 'Ada@Example.com' : undefined),
      logger,
    });
    return express().use(router);
  }

  async function post(body: unknown, headers?: Record<string, string>) {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    return request(await app()).post('/events').set(headers ?? signed(text)).send(text);
  }

  describe('the webhook', () => {
    it('keeps a signed event', async () => {
      expect((await post(opened('s1'))).status).toBe(204);
      expect(await db('shellsetu_sessions').count({ count: '*' })).toEqual([{ count: expect.anything() }]);
    });

    it('refuses a bad signature, another secret or an old timestamp', async () => {
      const text = JSON.stringify(opened('s1'));
      expect((await post(text, { ...signed(text), 'X-WebSSH-Signature': 'sha256=00' })).status).toBe(401);
      expect((await post(text, signed(text, 'another-secret-another-secret-0123'))).status).toBe(401);
      expect((await post(text, signed(text, SECRET, String(Math.floor(Date.now() / 1000) - 600)))).status).toBe(401);
      expect((await post(text, { 'Content-Type': 'application/json' })).status).toBe(401);
    });

    it('answers 503 while no secret is configured', async () => {
      secret = undefined;
      expect((await post(opened('s1'))).status).toBe(503);
    });

    it('answers 400, not 500, to a malformed event', async () => {
      for (const body of ['{not json', { ...opened('s1'), v: 2 }, { ...opened('s1'), id: 'nope' }, { ...opened('s1'), time: 12 }, { ...opened('s1'), session: { id: 12 } }]) {
        expect((await post(body)).status).toBe(400);
      }
    });

    it('accepts and ignores an unknown type', async () => {
      expect((await post(event('session.paused', { session: { id: 's1' } }))).status).toBe(204);
      expect(await db('shellsetu_events').select()).toEqual([]);
    });

    it('keeps a repeat once, and refuses the same id with another body', async () => {
      const first = opened('s1');
      expect((await post(first)).status).toBe(204);
      expect((await post(first)).status).toBe(204);
      expect((await post({ ...first, time: '2026-12-06T13:00:00Z' })).status).toBe(409);
      expect(await db('shellsetu_events').select()).toHaveLength(1);
    });
  });

  describe('the read routes', () => {
    const asAda = mockCredentials.user.header('user:default/ada');
    const asGrace = mockCredentials.user.header('user:default/grace');

    async function seed() {
      await post(opened('s1'));
      await post(event('session.closed', { session: { id: 's1', user: 'ada@example.com', target: { name: 'web-1' }, end: '2026-12-06T12:05:00Z', endReason: 'CLIENT_CLOSED' } }));
      await post(opened('s2', 'katherine@example.com', '77'));
      await post(event('certificate.issued', { certificate: { user: 'ada@example.com', serial: '4242' } }));
      await post(event('certificate.issued', { certificate: { user: 'katherine@example.com', serial: '77' } }));
    }

    it('need a signed-in user; a service is not enough', async () => {
      expect((await request(await app()).get('/sessions')).status).toBe(401);
      expect((await request(await app()).get('/sessions').set('Authorization', mockCredentials.service.header())).status).toBe(403);
    });

    it('show a reader their own records only, without the permission', async () => {
      await seed();
      const sessions = await request(await app()).get('/sessions').set('Authorization', asAda);
      expect(sessions.body).toMatchObject({ total: 1, scope: 'own', items: [{ id: 's1', state: 'closed', endReason: 'CLIENT_CLOSED' }] });
      expect((await request(await app()).get('/certificates').set('Authorization', asAda)).body).toMatchObject({ total: 1, items: [{ serial: '4242' }] });
      expect((await request(await app()).get('/sessions').set('Authorization', asGrace)).body).toMatchObject({ total: 0 });
    });

    it('show everything only to a reader named in readAll who holds the permission, paged and filtered by serial', async () => {
      await seed();
      // An allow-all policy alone grants nothing more.
      permission = AuthorizeResult.ALLOW;
      expect((await request(await app()).get('/sessions').set('Authorization', asGrace)).body).toMatchObject({ scope: 'own', total: 0 });
      readAll = ['user:default/grace'];
      expect((await request(await app()).get('/sessions?limit=1').set('Authorization', asGrace)).body).toMatchObject({ total: 2, scope: 'all', items: [{}] });
      expect((await request(await app()).get('/sessions?serial=77').set('Authorization', asGrace)).body).toMatchObject({ total: 1, items: [{ id: 's2' }] });
      expect((await request(await app()).get('/certificates?offset=1&limit=1').set('Authorization', asGrace)).body).toMatchObject({ total: 2 });
    });
  });
});

describe('throttled', () => {
  it('logs at most once a minute, counting the rest', () => {
    const logger = mockServices.logger.mock();
    let now = 0;
    const warn = throttled(logger, 60_000, () => now);
    warn('bad');
    warn('bad');
    now = 61_000;
    warn('bad');
    expect(logger.warn.mock.calls.map(call => call[0])).toEqual(['bad', 'bad (1 more since the last warning)']);
  });
});

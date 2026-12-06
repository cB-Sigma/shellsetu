import { mockCredentials, mockServices, startTestBackend } from '@backstage/backend-test-utils';
import { catalogServiceMock } from '@backstage/plugin-catalog-node/testUtils';
import request from 'supertest';
import { shellsetuAccessPlugin } from './plugin';
import { groupEntity, PEOPLE_LOCATION, serverEntity, SERVERS_LOCATION, TOKEN, userEntity } from './testUtils';

const entities = [
  groupEntity('team-web', { members: ['ada'] }),
  userEntity('ada', 'ada@example.com', ['group:default/team-web']),
  serverEntity('web-1', { 'shellsetu.io/host': '100.64.0.7' }),
];
const targets = '/api/shellsetu-access/api/v1/web-ssh/targets';
const body = { email: 'ada@example.com', clientAddress: '127.0.0.1' };

describe('the shellsetu-access plugin', () => {
  it('starts without settings, runs its migrations, and refuses every relay request', async () => {
    const { server } = await startTestBackend({
      features: [shellsetuAccessPlugin, catalogServiceMock.factory({ entities }), mockServices.rootConfig.factory({ data: {} })],
    });
    const response = await request(server).post(targets).set('Authorization', `Bearer ${TOKEN}`).send(body);
    expect(response.status).toBe(503);
  });

  it('answers the relay once configured', async () => {
    const { server } = await startTestBackend({
      features: [
        shellsetuAccessPlugin,
        catalogServiceMock.factory({ entities }),
        // As in production: a request without credentials is no one.
        mockServices.httpAuth.factory({ defaultCredentials: mockCredentials.none() }),
        mockServices.rootConfig.factory({
          data: {
            shellsetuAccess: {
              relayToken: TOKEN,
              trust: { servers: { locations: [SERVERS_LOCATION] }, people: { locations: [PEOPLE_LOCATION] } },
            },
          },
        }),
      ],
    });
    const response = await request(server).post(targets).set('Authorization', `Bearer ${TOKEN}`).send(body);
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ targets: [{ id: 'resource:default/web-1', name: 'web-1', host: '100.64.0.7' }] });
    expect((await request(server).post(targets).set('Authorization', 'Bearer wrong').send(body)).status).toBe(401);
    // The read routes are not open to unauthenticated callers.
    expect((await request(server).get('/api/shellsetu-access/servers/default/web-1')).status).toBe(401);
  });
});

describe('a malformed readAll entry', () => {
  it('is dropped with a warning: SSH still works, and the entry grants nothing', async () => {
    const { server } = await startTestBackend({
      features: [
        shellsetuAccessPlugin,
        catalogServiceMock.factory({ entities }),
        mockServices.httpAuth.factory({ defaultCredentials: mockCredentials.none() }),
        mockServices.rootConfig.factory({
          data: {
            shellsetuAccess: {
              relayToken: TOKEN,
              trust: { servers: { locations: [SERVERS_LOCATION] }, people: { locations: [PEOPLE_LOCATION] } },
              // "user:default/ada" is not a group: dropped, so it must not let Ada read everyone's sessions.
              readAll: { users: ['component:default/x'], groups: ['user:default/ada'] },
            },
          },
        }),
      ],
    });
    const response = await request(server).post(targets).set('Authorization', `Bearer ${TOKEN}`).send(body);
    expect(response.status).toBe(200);
    expect(response.body.targets.map((target: { name: string }) => target.name)).toEqual(['web-1']);
    const others = await request(server).get('/api/shellsetu-access/users/default/katherine/sessions').set('Authorization', mockCredentials.user.header('user:default/ada'));
    expect(others.status).toBe(403);
    const own = await request(server).get('/api/shellsetu-access/servers/default/web-1').set('Authorization', mockCredentials.user.header('user:default/ada'));
    expect(own.body.scope).toBe('own');
  });
});

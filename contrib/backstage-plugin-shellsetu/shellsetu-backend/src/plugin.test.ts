import { mockServices, startTestBackend } from '@backstage/backend-test-utils';
import { catalogServiceMock } from '@backstage/plugin-catalog-node/testUtils';
import request from 'supertest';
import { shellsetuPlugin } from './plugin';

describe('the shellsetu plugin', () => {
  it('starts without a secret, runs its migrations, and answers events 503', async () => {
    const { server } = await startTestBackend({ features: [shellsetuPlugin, catalogServiceMock.factory(), mockServices.rootConfig.factory({ data: {} })] });
    expect((await request(server).post('/api/shellsetu/events').send('{}')).status).toBe(503);
  });

  it('trims the secret and refuses an unsigned event', async () => {
    const { server } = await startTestBackend({
      features: [shellsetuPlugin, catalogServiceMock.factory(), mockServices.rootConfig.factory({ data: { shellsetu: { webhookSecret: ` ${'s'.repeat(40)}\n` } } })],
    });
    expect((await request(server).post('/api/shellsetu/events').send('{}')).status).toBe(401);
  });
});

import { portAllowed, reachesAnother } from './ports';
import { Resolver } from './hosts';

/** A resolver over a fixed table: a missing name does not exist; "flaky" cannot be resolved now. */
function resolverOf(table: Record<string, string[]>): Resolver {
  return async host => {
    if (host === 'flaky.example.com') throw new Error('SERVFAIL');
    return table[host] ?? (/^[0-9.:a-f]+$/.test(host) ? [host] : []);
  };
}

const web = { id: 'resource:default/web-1', host: '100.64.0.7', port: 22 };

describe('reachesAnother', () => {
  it('matches another server by spelling', async () => {
    expect(await reachesAnother(web, 2202, [web, { id: 'v', host: '100.64.0.7', port: 2202 }], resolverOf({}))).toBe(true);
  });
  it('matches another server spelled by DNS name', async () => {
    const vault = { id: 'resource:default/vault', host: 'vault.example.net', port: 2202 };
    expect(await reachesAnother(web, 2202, [web, vault], resolverOf({ 'vault.example.net': ['100.64.0.7'] }))).toBe(true);
  });
  it('treats a name that does not exist as no match', async () => {
    const ghost = { id: 'g', host: 'ghost.example.com', port: 2202 };
    expect(await reachesAnother(web, 2202, [web, ghost], resolverOf({}))).toBe(false);
  });
  it('fails closed when a name cannot be resolved now', async () => {
    const flaky = { id: 'f', host: 'flaky.example.com', port: 2202 };
    await expect(reachesAnother(web, 2202, [web, flaky], resolverOf({}))).rejects.toThrow('SERVFAIL');
  });
  it("lets the server's own port through without asking", async () => {
    expect(await reachesAnother(web, 22, [web], () => Promise.reject(new Error('not asked')))).toBe(false);
  });
});

describe('portAllowed', () => {
  it('refuses any other port by default', async () => {
    expect(await portAllowed({ server: web, port: 2203, endpoints: [web], allowChosenPorts: false, resolve: resolverOf({}) })).toBe(false);
    expect(await portAllowed({ server: web, port: 22, endpoints: [web], allowChosenPorts: false, resolve: resolverOf({}) })).toBe(true);
  });
  it('allows a free port when chosen ports are on', async () => {
    expect(await portAllowed({ server: web, port: 2203, endpoints: [web], allowChosenPorts: true, resolve: resolverOf({}) })).toBe(true);
  });
});

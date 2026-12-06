import { ConfigReader } from '@backstage/config';
import { orphaned, readSettings, trusted } from './settings';
import { PEOPLE_LOCATION, SERVERS_LOCATION, serverEntity, UNTRUSTED_LOCATION } from './testUtils';

describe('readSettings', () => {
  it('fails closed without a token or trusted sources, and says why', () => {
    const settings = readSettings(new ConfigReader({}));
    expect(settings.relayToken).toBeUndefined();
    expect(settings.problems).toHaveLength(3);
  });

  it('trims the token, reads trust, allowed hosts and chosen ports', () => {
    const settings = readSettings(
      new ConfigReader({
        shellsetuAccess: {
          relayToken: `  ${'x'.repeat(40)}\n`,
          trust: { servers: { locations: [SERVERS_LOCATION] }, people: { locations: [PEOPLE_LOCATION], namespaces: ['Default'] } },
          allowedHosts: ['100.64.0.0/10'],
          allowChosenPorts: true,
        },
      }),
    );
    expect(settings.problems).toEqual([]);
    expect(settings.relayToken).toBe('x'.repeat(40));
    expect(settings.people.namespaces).toEqual(['default']);
    expect(settings.allowChosenPorts).toBe(true);
  });

  it('defaults chosen ports to off and reports malformed allowed hosts', () => {
    const settings = readSettings(new ConfigReader({ shellsetuAccess: { relayToken: 'x'.repeat(40), trust: { servers: { locations: ['a'] }, people: { locations: ['b'] } }, allowedHosts: ['nope nope', '10.40/16'] } }));
    expect(settings.allowChosenPorts).toBe(false);
    expect(settings.membershipFrom).toBe('group');
    expect(settings.problems).toEqual(['shellsetuAccess.allowedHosts has entries that are neither a CIDR nor a host name: nope nope, 10.40/16']);
  });

  it('refuses trust by namespace alone, and an unknown membership source', () => {
    const settings = readSettings(
      new ConfigReader({ shellsetuAccess: { relayToken: 'x'.repeat(40), trust: { servers: { namespaces: ['infra'] }, people: { namespaces: ['default'], membershipFrom: 'user' } } } }),
    );
    expect(settings.problems).toEqual([
      expect.stringContaining('trust.servers names namespaces but no locations'),
      expect.stringContaining('trust.people names namespaces but no locations'),
      expect.stringContaining('membershipFrom'),
    ]);
  });
});

describe('readAll', () => {
  it('normalises references and reports what is not one', () => {
    const settings = readSettings(
      new ConfigReader({
        shellsetuAccess: {
          relayToken: 'x'.repeat(40),
          trust: { servers: { locations: ['a'] }, people: { locations: ['b'] } },
          readAll: { users: ['ada', 'User:Default/Grace', 'group:default/x', 'a:b:c/d/e'], groups: ['sec-admins', 'user:default/ada'] },
        },
      }),
    );
    expect(settings.readAll).toEqual({ users: ['user:default/ada', 'user:default/grace'], groups: ['group:default/sec-admins'] });
    // Malformed entries are dropped with a warning naming them; they do not stop the service.
    expect(settings.problems).toEqual([]);
    expect(settings.warnings).toEqual([
      expect.stringContaining('readAll.users has "group:default/x"'),
      expect.stringContaining('readAll.users has "a:b:c/d/e"'),
      expect.stringContaining('readAll.groups has "user:default/ada"'),
    ]);
  });

  it('still refuses an empty entry', () => {
    const settings = readSettings(
      new ConfigReader({ shellsetuAccess: { relayToken: 'x'.repeat(40), trust: { servers: { locations: ['a'] }, people: { locations: ['b'] } }, readAll: { users: ['ada', '  '] } } }),
    );
    expect(settings.problems).toEqual(['shellsetuAccess.readAll.users has an empty entry']);
  });
});

describe('trusted', () => {
  const entity = serverEntity('web-1', { 'shellsetu.io/host': '10.0.0.1' });
  const rule = (locations: string[], namespaces: string[] = [], subLocations: string[] = []) => ({ locations, namespaces, subLocations });
  it('requires the origin and emitting locations, and the namespace when given', () => {
    expect(trusted(entity, rule([SERVERS_LOCATION]))).toBe(true);
    expect(trusted(entity, rule([PEOPLE_LOCATION]))).toBe(false);
    expect(trusted(entity, rule([SERVERS_LOCATION], ['infra']))).toBe(false);
    expect(trusted(serverEntity('x', {}, undefined, { origin: UNTRUSTED_LOCATION }), rule([SERVERS_LOCATION]))).toBe(false);
    const nested = serverEntity('x', {}, undefined, { emitter: 'url:https://elsewhere.example/x.yaml' });
    expect(trusted(nested, rule([SERVERS_LOCATION]))).toBe(false);
    expect(trusted(nested, rule([SERVERS_LOCATION], [], ['url:https://elsewhere.example/x.yaml']))).toBe(true);
  });
  it('matches locations exactly: a glob location lists each matched file in subLocations', () => {
    const base = rule([SERVERS_LOCATION], [], ['url:https://git.example.com/infra/servers/']);
    for (const emitter of [`${SERVERS_LOCATION}/`, `${SERVERS_LOCATION}?ref=x`, SERVERS_LOCATION.toUpperCase(), 'url:https://git.example.com/infra/servers/a.yaml', 'url:https://git.example.com/infra/../infra/servers.yaml']) {
      expect([emitter, trusted(serverEntity('x', {}, undefined, { emitter }), base)]).toEqual([emitter, false]);
    }
    expect(trusted(serverEntity('x', {}, undefined, { emitter: 'url:https://git.example.com/infra/servers/' }), base)).toBe(true);
  });
  it('trusts nothing without locations, whatever the namespaces', () => {
    expect(trusted(entity, rule([]))).toBe(false);
    expect(trusted(entity, rule([], ['default']))).toBe(false);
  });
  it('knows orphans', () => {
    expect(orphaned(serverEntity('x', {}, undefined, { orphan: true }))).toBe(true);
    expect(orphaned(entity)).toBe(false);
  });
});

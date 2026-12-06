import { serverEntity, userEntity } from './testUtils';
import { allowedServers, findPerson, groupRef, mayOpen, parseEndpoint, parsePort, parseServer, validHost } from './rule';

describe('parseServer', () => {
  it('reads host, port, owner and access groups', () => {
    const server = parseServer(
      serverEntity('pay-1', { 'shellsetu.io/host': '100.64.0.34', 'shellsetu.io/port': '2222', 'shellsetu.io/access-groups': 'team-sre, group:default/team-audit' }, 'group:default/team-payments'),
    );
    expect(server).toEqual({
      id: 'resource:default/pay-1',
      name: 'pay-1',
      host: '100.64.0.34',
      port: 2222,
      owner: 'group:default/team-payments',
      groups: ['group:default/team-payments', 'group:default/team-sre', 'group:default/team-audit'],
    });
  });

  it('defaults the port to 22', () => {
    expect(parseServer(serverEntity('web-1', { 'shellsetu.io/host': 'web-1.example.com' }))?.port).toBe(22);
  });

  it('leaves out what is not a well-formed ssh-server', () => {
    expect(parseServer(serverEntity('x', {}))).toBeUndefined();
    expect(parseServer(serverEntity('x', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/t', { type: 'database' }))).toBeUndefined();
    for (const host of ['', 'bad host', 'http://web-1', '-web', '1.2.3', 'a'.repeat(254), 'web_1', '10.0.0.1/24', 'fe80::1%eth0']) {
      expect(parseServer(serverEntity('x', { 'shellsetu.io/host': host }))).toBeUndefined();
    }
    for (const port of ['0', '65536', '022', '22a', '-1', ' 22', '']) {
      expect(parseServer(serverEntity('x', { 'shellsetu.io/host': '10.0.0.1', 'shellsetu.io/port': port }))).toBeUndefined();
    }
  });

  it('grants nothing through an owner that is not a group', () => {
    expect(parseServer(serverEntity('x', { 'shellsetu.io/host': '10.0.0.1' }, 'user:default/ada'))).toBeUndefined();
    expect(parseServer(serverEntity('x', { 'shellsetu.io/host': '10.0.0.1' }, ''))).toBeUndefined();
  });

  it('ignores access groups that are not groups', () => {
    const server = parseServer(serverEntity('x', { 'shellsetu.io/host': '10.0.0.1', 'shellsetu.io/access-groups': 'user:default/ada,,component:default/c' }));
    expect(server?.groups).toEqual(['group:default/team-web']);
  });
});

describe('helpers', () => {
  it('validHost', () => {
    expect(validHost('10.0.0.1')).toBe(true);
    expect(validHost('2001:db8::5')).toBe(true);
    expect(validHost('web-1')).toBe(true);
    expect(validHost(5)).toBe(false);
  });
  it('parsePort', () => {
    expect(parsePort(undefined)).toBe(22);
    expect(parsePort('65535')).toBe(65535);
    expect(parsePort(2222)).toBeUndefined();
  });
  it('groupRef', () => {
    expect(groupRef('Team-Web', 'default')).toBe('group:default/team-web');
    expect(groupRef('user:ada', 'default')).toBeUndefined();
    expect(groupRef('a:b:c/d/e', 'default')).toBeUndefined();
  });
});

describe('findPerson', () => {
  const ada = userEntity('ada', 'ada@example.com', ['group:default/team-web']);

  it('finds the one user with the address, ASCII case aside', () => {
    expect(findPerson([ada], 'Ada@Example.com')).toEqual({ ref: 'user:default/ada', email: 'ada@example.com', groups: new Set(['group:default/team-web']) });
  });

  it('refuses an unknown, ambiguous or look-alike address', () => {
    expect(findPerson([ada], 'grace@example.com')).toBeUndefined();
    expect(findPerson([ada, userEntity('ada2', 'ADA@example.com', [])], 'ada@example.com')).toBeUndefined();
    // Unicode case folding is not applied: the Kelvin sign is not a K.
    expect(findPerson([userEntity('k', 'k@example.com', [])], 'K@example.com')).toBeUndefined();
    expect(findPerson([userEntity('n', undefined, [])], 'n@example.com')).toBeUndefined();
  });

  it('ignores entities that are not users', () => {
    expect(findPerson([{ ...ada, kind: 'Group' }], 'ada@example.com')).toBeUndefined();
  });
});

describe('mayOpen', () => {
  const web1 = parseServer(serverEntity('web-1', { 'shellsetu.io/host': '100.64.0.7' }))!;
  const pay1 = parseServer(serverEntity('pay-1', { 'shellsetu.io/host': '100.64.0.34' }, 'group:default/team-payments'))!;
  const build1 = parseServer(serverEntity('build-1', { 'shellsetu.io/host': '100.64.0.75', 'shellsetu.io/access-groups': 'team-web' }, 'group:default/team-platform'))!;

  it('allows a member of the owner group or of an access group', () => {
    const ada = findPerson([userEntity('ada', 'ada@example.com', ['group:default/team-web'])], 'ada@example.com');
    expect(mayOpen(ada, web1)).toBe(true);
    expect(mayOpen(ada, build1)).toBe(true);
    expect(mayOpen(ada, pay1)).toBe(false);
    expect(allowedServers(ada, [web1, pay1, build1]).map(server => server.name)).toEqual(['build-1', 'web-1']);
  });

  it('denies by default', () => {
    expect(mayOpen(undefined, web1)).toBe(false);
    expect(mayOpen(findPerson([userEntity('x', 'x@example.com', [])], 'x@example.com'), web1)).toBe(false);
    expect(mayOpen(findPerson([userEntity('ada', 'ada@example.com', ['group:default/team-web'])], 'ada@example.com'), undefined)).toBe(false);
  });

  it('follows a membership removed from the catalog', () => {
    const before = findPerson([userEntity('ada', 'ada@example.com', ['group:default/team-payments'])], 'ada@example.com');
    const after = findPerson([userEntity('ada', 'ada@example.com', [])], 'ada@example.com');
    expect(mayOpen(before, pay1)).toBe(true);
    expect(mayOpen(after, pay1)).toBe(false);
  });
});

describe('parseEndpoint', () => {
  it('reads every ssh-server with a usable host and port, valid or not', () => {
    // A port with leading zeros, an owner that is a user: refused as a server, but its endpoint is still known.
    expect(parseEndpoint(serverEntity('vault', { 'shellsetu.io/host': '100.64.0.7', 'shellsetu.io/port': '02202' }, 'user:default/root'))).toEqual({
      id: 'resource:default/vault',
      host: '100.64.0.7',
      port: 2202,
    });
    expect(parseEndpoint(serverEntity('x', { 'shellsetu.io/host': 'bad host' }))).toBeUndefined();
    expect(parseEndpoint(serverEntity('x', { 'shellsetu.io/host': '10.0.0.1', 'shellsetu.io/port': '70000' }))).toBeUndefined();
  });
});

describe('the e-mail address', () => {
  it('names nobody without exactly one @', () => {
    const users = [userEntity('ada', 'ada@example.com', [])];
    for (const email of ['ada', 'ada@@example.com', 'ada@example.com@x', '@example.com', 'ada@']) expect(findPerson(users, email)).toBeUndefined();
  });
});

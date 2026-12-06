import { canonicalIp, hostAllowed, parseAllowedHosts } from './hosts';

describe('canonicalIp', () => {
  it('writes an IPv4-mapped address as IPv4, in every spelling', () => {
    expect(canonicalIp('::ffff:a00:5')).toBe('10.0.0.5');
    expect(canonicalIp('::ffff:10.0.0.5')).toBe('10.0.0.5');
    expect(canonicalIp('0:0:0:0:0:ffff:0a00:0005')).toBe('10.0.0.5');
    expect(canonicalIp('10.0.0.5')).toBe('10.0.0.5');
  });
  it('expands IPv6 so that spellings compare equal', () => {
    expect(canonicalIp('2001:DB8::5')).toBe(canonicalIp('2001:db8:0:0:0:0:0:5'));
  });
  it('refuses shorthand, hex and zoned forms', () => {
    for (const text of ['10.1', '0x0a.0.0.1', '010.0.0.1', 'fe80::1%eth0', 'web-1', '']) expect(canonicalIp(text)).toBeUndefined();
  });
});

describe('allowedHosts', () => {
  const { allowed, invalid } = parseAllowedHosts(['100.64.0.0/10', '2001:db8::/32', '10.9.9.9', 'bastion.example.com', '*.servers.example.com', 'not a host', '300.0.0.0/8']);
  it('reads CIDRs, addresses, names and subdomain patterns', () => {
    expect(invalid).toEqual(['not a host', '300.0.0.0/8']);
  });
  it('allows addresses by network, names by name', () => {
    expect(hostAllowed(allowed, '100.64.0.34')).toBe(true);
    expect(hostAllowed(allowed, '::ffff:100.64.0.34')).toBe(true);
    expect(hostAllowed(allowed, '2001:db8::5')).toBe(true);
    expect(hostAllowed(allowed, '10.9.9.9')).toBe(true);
    expect(hostAllowed(allowed, 'Bastion.Example.com.')).toBe(true);
    expect(hostAllowed(allowed, 'web-1.servers.example.com')).toBe(true);
    expect(hostAllowed(allowed, 'servers.example.com')).toBe(false);
    expect(hostAllowed(allowed, '10.0.0.5')).toBe(false);
    expect(hostAllowed(allowed, 'vault.example.net')).toBe(false);
  });
});

describe('allowedHosts edge cases', () => {
  const { allowed, invalid } = parseAllowedHosts(['10.20.0.0/16', '*.servers.example.com', 'db.example.com', '::ffff:10.30.0.0/112', '10.40/16', '*', 'bücher.example', '10.60.0.1/16', '10.0.0.0/33', '2001:db8::1/32']);
  it('refuses loose CIDRs, host bits, a bare *, and names that are not ASCII', () => {
    expect(invalid).toEqual(['10.40/16', '*', 'bücher.example', '10.60.0.1/16', '10.0.0.0/33', '2001:db8::1/32']);
  });
  it('allows by address and by exact name or subdomain only', () => {
    const cases: [string, boolean][] = [
      ['10.20.1.1', true],
      ['::ffff:10.20.1.1', true],
      ['::ffff:a14:101', true],
      ['10.30.0.9', true],
      ['0x0a140101', false],
      ['10.20.1.1.nip.io', false],
      ['a.servers.example.com.', true],
      ['A.SERVERS.EXAMPLE.COM', true],
      ['servers.example.com', false],
      ['evil-servers.example.com', false],
      ['db.example.com.', true],
      ['x.db.example.com', false],
      ['10.40.0.1', false],
      ['127.0.0.1', false],
    ];
    for (const [host, expected] of cases) expect([host, hostAllowed(allowed, host)]).toEqual([host, expected]);
  });
});

import { bytes, clock, duration, endpoint, trailLink, verification } from './format';

describe('format', () => {
  it('duration', () => {
    expect(duration(undefined)).toBe('');
    expect(duration('2026-12-06T12:00:00Z', '2026-12-06T12:00:42Z')).toBe('42s');
    expect(duration('2026-12-06T12:00:00Z', '2026-12-06T12:04:12Z')).toBe('4m 12s');
    expect(duration('2026-12-06T12:00:00Z', '2026-12-06T13:03:00Z')).toBe('1h 03m');
    expect(duration('2026-12-06T12:00:00Z', undefined, Date.parse('2026-12-06T12:00:05Z'))).toBe('5s');
    expect(duration('2026-12-06T12:00:05Z', '2026-12-06T12:00:00Z')).toBe('0s');
  });

  it('bytes', () => {
    expect(bytes(undefined)).toBe('');
    expect(bytes(900)).toBe('900 B');
    expect(bytes(18233)).toBe('17.8 KB');
    expect(bytes(3 * 1024 * 1024)).toBe('3.0 MB');
  });

  it('endpoint', () => {
    expect(endpoint({ host: '10.0.0.1' })).toBe('10.0.0.1');
    expect(endpoint({ host: '10.0.0.1', port: 22 })).toBe('10.0.0.1');
    expect(endpoint({ host: '10.0.0.1', port: 2222 })).toBe('10.0.0.1:2222');
  });

  it('clock leaves out today', () => {
    expect(clock(undefined)).toBe('');
    expect(clock(new Date().toISOString())).not.toMatch(/20\d\d/);
  });

  it('says what an unverified certificate means: unknown, not forged', () => {
    expect(verification(true)).toBe('issued by this relay');
    expect(verification(false)).toBe('issuer not known to this relay');
    expect(verification(undefined)).toBe('issuer not known to this relay');
  });

  it('trailLink fills the template, encoded', () => {
    const session = { id: 's 1', user: 'ada@example.com', start: '2026-12-06T12:00:00Z', end: '2026-12-06T12:10:00Z', target: { name: 'web-1' }, certificate: { serial: '4242' } };
    expect(trailLink(undefined, session)).toBeUndefined();
    expect(trailLink('https://g.example/d?s={serial}&h={host}&u={user}&id={session}&f={from}&t={to}', session)).toBe(
      `https://g.example/d?s=4242&h=web-1&u=ada%40example.com&id=s%201&f=${Date.parse(session.start) - 60000}&t=${Date.parse(session.end) + 60000}`,
    );
    expect(trailLink('x', { ...session, start: undefined })).toBeUndefined();
  });
});

import { checkEvent, mergeSession } from './event';

const base = { v: 1, id: '0123456789abcdef0123456789abcdef', time: '2026-12-06T12:00:00.123Z' };

describe('checkEvent', () => {
  it('accepts the documented shapes', () => {
    expect(checkEvent({ ...base, type: 'session.opened', session: { id: '0f8c2a6e-3b1d-4c5e-9a7b-112233445566', certificate: { serial: '4242' } } }).event).toBeDefined();
    expect(checkEvent({ ...base, type: 'certificate.issued', certificate: { serial: '0', user: 'ada@example.com' } }).event).toBeDefined();
    expect(checkEvent({ ...base, type: 'future.kind' }).event).toBeDefined();
  });

  it('refuses what does not fit, with a reason', () => {
    for (const body of [
      [],
      { ...base, v: 2, type: 'session.opened', session: { id: 'x' } },
      { ...base, id: 'ABC', type: 'session.opened', session: { id: 'x' } },
      { ...base, type: 'x'.repeat(65) },
      { ...base, time: 'yesterday', type: 'session.opened', session: { id: 'x' } },
      { ...base, time: 7, type: 'session.opened', session: { id: 'x' } },
      { ...base, time: `2026-12-06T12:00:00Z${'0'.repeat(40)}`, type: 'session.opened', session: { id: 'x' } },
      { ...base, type: 'session.opened' },
      { ...base, type: 'session.closed', session: { id: 42 } },
      { ...base, type: 'session.closed', session: { id: 'x'.repeat(65) } },
      { ...base, type: 'session.opened', session: { id: 'x', certificate: { serial: '007' } } },
      { ...base, type: 'certificate.issued' },
      { ...base, type: 'certificate.issued', certificate: { serial: 4242 } },
    ]) {
      const { event, problem } = checkEvent(body);
      expect(event).toBeUndefined();
      expect(problem).toEqual(expect.any(String));
    }
  });
});

describe('mergeSession', () => {
  const opened = { id: 's1', user: 'ada@example.com', target: { id: 'web-1', name: 'web-1', host: '10.0.0.1' }, start: '2026-12-06T12:00:00Z' };
  const closed = { id: 's1', user: 'ada@example.com', target: { id: 'web-1', name: 'web-1', host: '10.0.0.1', port: 2222 }, start: '2026-12-06T12:00:00Z', end: '2026-12-06T12:05:00Z', endReason: 'CLIENT_CLOSED' };

  it('is the opened event until it closes', () => {
    expect(mergeSession(opened, undefined)).toMatchObject({ id: 's1', state: 'open', start: opened.start });
  });
  it('overlays the closed event, whatever order they came in', () => {
    const merged = mergeSession(opened, closed);
    expect(merged).toMatchObject({ state: 'closed', end: closed.end, endReason: 'CLIENT_CLOSED', target: { host: '10.0.0.1', port: 2222 } });
    expect(mergeSession(undefined, closed)).toMatchObject({ state: 'closed', start: closed.start });
  });
});

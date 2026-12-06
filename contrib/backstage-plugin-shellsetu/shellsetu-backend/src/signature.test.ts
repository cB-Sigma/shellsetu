import { verifySignature } from './signature';

describe('verifySignature', () => {
  // The test vector of ShellSetu's docs/WEBHOOKS.md (internal/events/webhook_test.go, TestAKnownSignatureValue).
  const vector = {
    secret: 's3cret',
    timestamp: '1700000000',
    signature: 'sha256=bf81b0df9ab63212348caadf6ab8b1fc3d2c0c0cb838b2f767a6c1f11d1fa717',
    body: Buffer.from('{"v":1}'),
    nowSeconds: 1700000000,
  };

  it('accepts the documented test vector', () => {
    expect(verifySignature(vector)).toBe(true);
  });

  it('refuses another body, secret or signature', () => {
    expect(verifySignature({ ...vector, body: Buffer.from('{"v":2}') })).toBe(false);
    expect(verifySignature({ ...vector, secret: 'other' })).toBe(false);
    expect(verifySignature({ ...vector, signature: undefined })).toBe(false);
    expect(verifySignature({ ...vector, signature: 'sha256=zz' })).toBe(false);
  });

  it('refuses a timestamp more than five minutes away', () => {
    expect(verifySignature({ ...vector, nowSeconds: 1700000000 + 301 })).toBe(false);
    expect(verifySignature({ ...vector, nowSeconds: 1700000000 - 301 })).toBe(false);
    expect(verifySignature({ ...vector, nowSeconds: 1700000000 + 299 })).toBe(true);
  });
});

import { describe, expect, it } from 'vitest';
import { issueGrant, publicKeys, type PlatformEnv } from './demo-platform/grants';
import { decodeJwt, verifyJwt } from './shared/jwt';

// The platform's signing key and the ID it publishes it under. What it signs, and for whom, is
// covered end to end in e2e.test.ts.

const ISSUER = 'https://platform.example.com';

/** A platform with a fresh signing key, with or without a `kid` of the operator's choosing. */
async function platform(kid?: string): Promise<PlatformEnv> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  return { ISSUER, SIGNING_KEY: JSON.stringify(kid ? { ...jwk, kid } : jwk) };
}

const publishedKid = async (env: PlatformEnv) => ((await publicKeys(env)).keys[0] as JsonWebKey & { kid: string }).kid;
const grant = (env: PlatformEnv) => issueGrant(env, { agent: 'release-bot', audience: 'https://auth.example.com' });

describe('the platform’s signing key', () => {
  it('publishes each key under an ID of its own, so a server never checks a new key’s grants against the old key', async () => {
    const before = await platform();
    const after = await platform(); // The key was rotated; nobody chose a `kid` either time.

    expect(await publishedKid(before)).not.toBe(await publishedKid(after));
    expect(await publishedKid(before)).toBe(await publishedKid(before));
  });

  it('signs grants under the ID it publishes, and they verify against the published key', async () => {
    const env = await platform();
    const signed = await grant(env);

    expect(decodeJwt(signed)?.header).toMatchObject({ kid: await publishedKid(env), typ: 'oauth-wag+jwt' });
    expect(await verifyJwt(signed, (await publicKeys(env)).keys)).not.toBeNull();
    // A rotated key's grants don't verify against the old published key.
    expect(await verifyJwt(await grant(await platform()), (await publicKeys(env)).keys)).toBeNull();
  });

  it('keeps an ID the operator chose', async () => {
    expect(await publishedKid(await platform('2026-12'))).toBe('2026-12');
  });
});

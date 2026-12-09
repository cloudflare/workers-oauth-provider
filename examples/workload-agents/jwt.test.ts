import { describe, expect, it } from 'vitest';
import { decodeJwt, signEs256Jwt, verifyJwt } from './shared/jwt';

// The verifier the platform checks Workers' Cloudflare tokens with. Cloudflare's issuer publishes
// ES256 and RS256 keys, so both are covered; the e2e stand-in signs only ES256.

const encode = (value: unknown) =>
  btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const base64Url = (bytes: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

const ec = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
  'sign',
  'verify',
])) as CryptoKeyPair;
const rsaParams = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};
const rsa = (await crypto.subtle.generateKey(rsaParams, true, ['sign', 'verify'])) as CryptoKeyPair;
const publicJwk = async (key: CryptoKey, kid: string) =>
  ({ ...((await crypto.subtle.exportKey('jwk', key)) as JsonWebKey), kid }) as JsonWebKey;
const keys = [await publicJwk(ec.publicKey, 'ec-1'), await publicJwk(rsa.publicKey, 'rsa-1')];

const now = Math.floor(Date.now() / 1000);
const claims = (overrides: Record<string, unknown> = {}) => ({
  sub: 'worker:1',
  iat: now,
  nbf: now,
  exp: now + 300,
  ...overrides,
});

async function signRs256(header: Record<string, unknown>, body: Record<string, unknown>): Promise<string> {
  const input = `${encode({ alg: 'RS256', ...header })}.${encode(body)}`;
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', rsa.privateKey, new TextEncoder().encode(input));
  return `${input}.${base64Url(signature)}`;
}

describe('verifyJwt', () => {
  it('accepts a token signed with either algorithm Cloudflare lists', async () => {
    const es256 = await signEs256Jwt(ec.privateKey, { typ: 'JWT', kid: 'ec-1' }, claims());
    const rs256 = await signRs256({ typ: 'JWT', kid: 'rsa-1' }, claims());
    expect((await verifyJwt(es256, keys))?.claims.sub).toBe('worker:1');
    expect((await verifyJwt(rs256, keys))?.claims.sub).toBe('worker:1');
  });

  it('refuses a token whose claims were changed after signing', async () => {
    const [header, , signature] = (await signEs256Jwt(ec.privateKey, { kid: 'ec-1' }, claims())).split('.');
    expect(await verifyJwt(`${header}.${encode(claims({ sub: 'worker:2' }))}.${signature}`, keys)).toBeNull();
  });

  it('refuses a token outside its lifetime', async () => {
    expect(
      await verifyJwt(await signEs256Jwt(ec.privateKey, { kid: 'ec-1' }, claims({ exp: now - 1 })), keys)
    ).toBeNull();
    expect(
      await verifyJwt(await signEs256Jwt(ec.privateKey, { kid: 'ec-1' }, claims({ nbf: now + 600 })), keys)
    ).toBeNull();
    expect(
      await verifyJwt(await signEs256Jwt(ec.privateKey, { kid: 'ec-1' }, claims({ exp: undefined })), keys)
    ).toBeNull();
  });

  it('refuses a key the header does not name, or one of another algorithm', async () => {
    expect(await verifyJwt(await signEs256Jwt(ec.privateKey, { kid: 'unknown' }, claims()), keys)).toBeNull();
    expect(await verifyJwt(await signEs256Jwt(ec.privateKey, {}, claims()), keys)).toBeNull();
    // An ES256 token that names the RSA key.
    expect(await verifyJwt(await signEs256Jwt(ec.privateKey, { kid: 'rsa-1' }, claims()), keys)).toBeNull();
    expect(await verifyJwt(`${encode({ alg: 'none', kid: 'ec-1' })}.${encode(claims())}.`, keys)).toBeNull();
  });

  it('refuses anything that is not a JWT', async () => {
    for (const token of ['', 'a.b', 'a.b.c', `${encode([])}.${encode({})}.x`]) {
      expect(await verifyJwt(token, keys)).toBeNull();
      expect(decodeJwt(token)).toBeNull();
    }
  });
});

/**
 * Unit tests for the pure EMA validators in `src/ema/*`.
 *
 * These tests demonstrate the testability win from the restructure: each
 * validator is a free function operating on plain data, so we don't need to
 * spin up an `OAuthProvider`, mock a fetch, or seed a KV store. They run in
 * milliseconds and pin individual checks one-by-one — adding a new claim
 * check becomes a few lines, not a full integration setup.
 */

import { afterEach, describe, expect, it, vi } from 'vite-plus/test';

import { EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS, type EmaSupportedAlg } from '../src/ema/constants';
import { createDefaultJwksProvider } from '../src/ema/jwks';
import { parseIdJag } from '../src/ema/parser';
import { emaErrorToWire } from '../src/ema/result';
import { isJwtAlgorithmAvailable, selectJwk, verifyIdJagSignature } from '../src/ema/signature';
import type { EmaTrustedIssuer, JsonWebKeySet } from '../src/ema/types';
import {
  computeEmaAccessTokenTTL,
  parseEmaScopeParam,
  resolveTrustedIssuer,
  validateEmaMapperResult,
  validateIdJagClaims,
  validateIdJagHeader,
} from '../src/ema/validators';
import { RFC9964_ML_DSA_44 } from './fixtures/rfc9964-ml-dsa';

function b64url(input: string): string {
  return btoa(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function base64UrlDecode(input: string): Uint8Array {
  const binary = atob(input.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function buildAssertion(header: object, payload: object): string {
  // The signature segment must be valid base64url; the actual byte content is
  // irrelevant for parser tests since signature verification is a separate step.
  return `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}.${b64url('sig')}`;
}

const trustedIssuer: EmaTrustedIssuer = {
  issuer: 'https://idp.example.com',
  jwksUri: 'https://idp.example.com/jwks.json',
  algorithms: ['RS256'],
  audience: 'https://as.example.com',
};

const validClaims = {
  iss: 'https://idp.example.com',
  sub: 'user-123',
  aud: 'https://as.example.com',
  resource: 'https://mcp.example.com',
  client_id: 'client-xyz',
  jti: 'jti-abc',
  exp: 2_000_000_000,
  iat: 1_999_999_700,
  scope: 'read write',
};

const claimsArgs = {
  trustedIssuer,
  expectedAudience: 'https://as.example.com',
  clientId: 'client-xyz',
  configuredResource: 'https://mcp.example.com',
  now: 1_999_999_800,
  clockSkewSeconds: 60,
  maxAssertionLifetimeSeconds: 300,
};

describe('parseIdJag', () => {
  it('rejects an empty assertion as missing', () => {
    expect(parseIdJag('', 1024)).toMatchObject({ ok: false, error: { reason: 'assertion_missing' } });
  });

  it('rejects an oversized assertion', () => {
    expect(parseIdJag('x'.repeat(2000), 1024)).toMatchObject({
      ok: false,
      error: { reason: 'assertion_too_large' },
    });
  });

  it('rejects a non-3-segment assertion', () => {
    expect(parseIdJag('one.two', 1024)).toMatchObject({ ok: false, error: { reason: 'assertion_malformed' } });
  });

  it('rejects assertions with malformed JSON', () => {
    expect(parseIdJag('aaa.bbb.ccc', 1024)).toMatchObject({
      ok: false,
      error: { reason: 'assertion_malformed' },
    });
  });

  it('parses a valid 3-segment assertion', () => {
    const assertion = buildAssertion({ typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256' }, validClaims);
    const result = parseIdJag(assertion, 1024);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.header).toMatchObject({ typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256' });
      expect(result.value.rawClaims.iss).toBe('https://idp.example.com');
    }
  });
});

describe('validateIdJagHeader', () => {
  it('requires the oauth-id-jag+jwt typ', () => {
    const r = validateIdJagHeader({ typ: 'JWT', alg: 'RS256' }, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_typ' } });
  });

  it('rejects alg=none', () => {
    const r = validateIdJagHeader(
      { typ: EMA_ID_JAG_JWT_TYPE, alg: 'none' },
      EMA_ID_JAG_JWT_TYPE,
      EMA_SUPPORTED_JWT_ALGORITHMS
    );
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_alg' } });
  });

  it('rejects unsupported alg', () => {
    const r = validateIdJagHeader(
      { typ: EMA_ID_JAG_JWT_TYPE, alg: 'HS256' },
      EMA_ID_JAG_JWT_TYPE,
      EMA_SUPPORTED_JWT_ALGORITHMS
    );
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_alg' } });
  });

  it('extracts kid when present', () => {
    const r = validateIdJagHeader(
      { typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256', kid: 'k1' },
      EMA_ID_JAG_JWT_TYPE,
      EMA_SUPPORTED_JWT_ALGORITHMS
    );
    expect(r).toMatchObject({ ok: true, value: { typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256', kid: 'k1' } });
  });

  it.each([[''], [42], [null], [['k1']]])('rejects a kid of %j as malformed', (kid) => {
    const r = validateIdJagHeader(
      { typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256', kid },
      EMA_ID_JAG_JWT_TYPE,
      EMA_SUPPORTED_JWT_ALGORITHMS
    );
    expect(r).toMatchObject({ ok: false, error: { reason: 'assertion_malformed' } });
  });

  it.each([
    ['crit', ['exp']],
    ['b64', false],
  ])('rejects a %s header, which no implemented extension understands', (name, value) => {
    const r = validateIdJagHeader(
      { typ: EMA_ID_JAG_JWT_TYPE, alg: 'RS256', [name]: value },
      EMA_ID_JAG_JWT_TYPE,
      EMA_SUPPORTED_JWT_ALGORITHMS
    );
    expect(r).toMatchObject({ ok: false, error: { reason: 'assertion_malformed' } });
  });

  it.each(['oauth-id-jag+jwt', 'OAuth-ID-JAG+JWT', 'application/oauth-id-jag+jwt', 'Application/OAUTH-ID-JAG+JWT'])(
    'accepts typ %s, compared as a media type',
    (typ) => {
      const r = validateIdJagHeader({ typ, alg: 'RS256' }, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
      expect(r).toMatchObject({ ok: true, value: { typ } });
    }
  );

  it.each(['application/jwt', 'oauth-id-jag', 'text/oauth-id-jag+jwt', 'application/application/oauth-id-jag+jwt'])(
    'rejects typ %s',
    (typ) => {
      const r = validateIdJagHeader({ typ, alg: 'RS256' }, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
      expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_typ' } });
    }
  );

  it.each(['RS384', 'RS512', 'PS256', 'ES384', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])('accepts alg %s', (alg) => {
    const r = validateIdJagHeader({ typ: EMA_ID_JAG_JWT_TYPE, alg }, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
    expect(r).toMatchObject({ ok: true, value: { alg } });
  });

  it.each(['PS384', 'ES512', 'EdDSA', 'ml-dsa-44', 'ML-DSA-65-ES256'])('rejects alg %s', (alg) => {
    const r = validateIdJagHeader({ typ: EMA_ID_JAG_JWT_TYPE, alg }, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_alg' } });
  });
});

describe('resolveTrustedIssuer', () => {
  const issuers: EmaTrustedIssuer[] = [
    { issuer: 'https://idp1.example.com', jwksUri: 'https://idp1.example.com/jwks.json', algorithms: ['RS256'] },
    { issuer: 'https://idp2.example.com', jwksUri: 'https://idp2.example.com/jwks.json', algorithms: ['ES256'] },
  ];
  const resolver = async ({ iss }: { iss: string }) => issuers.find((c) => c.issuer === iss) ?? null;
  const ctx = {
    env: {} as unknown,
    request: new Request('https://as.example.com/oauth/token'),
    clientInfo: { clientId: 'client-xyz' } as any,
  };

  it('rejects non-string iss', async () => {
    const r = await resolveTrustedIssuer({ iss: 42, alg: 'RS256', resolver, ...ctx });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_claim', claim: 'iss' } });
  });

  it('rejects when the resolver returns null (issuer not trusted)', async () => {
    const r = await resolveTrustedIssuer({ iss: 'https://attacker.example.com', alg: 'RS256', resolver, ...ctx });
    expect(r).toMatchObject({ ok: false, error: { reason: 'issuer_not_trusted' } });
  });

  it('reports invalid_alg when alg is not in the resolved issuer allowlist', async () => {
    const r = await resolveTrustedIssuer({ iss: 'https://idp1.example.com', alg: 'ES256', resolver, ...ctx });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_alg', got: 'ES256' } });
  });

  it('allows only RS256 when the resolved issuer omits algorithms', async () => {
    const defaultAlgResolver = async () => ({
      issuer: 'https://idp1.example.com',
      jwksUri: 'https://idp1.example.com/jwks.json',
    });
    const r = await resolveTrustedIssuer({
      iss: 'https://idp1.example.com',
      alg: 'ES256',
      resolver: defaultAlgResolver,
      ...ctx,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_alg', got: 'ES256' } });
  });

  it('returns the matching issuer when alg is allowed', async () => {
    const r = await resolveTrustedIssuer({ iss: 'https://idp2.example.com', alg: 'ES256', resolver, ...ctx });
    expect(r.ok && r.value.issuer).toBe('https://idp2.example.com');
  });

  it('supports async resolvers (e.g. KV/D1 lookups)', async () => {
    const asyncResolver = async ({ iss }: { iss: string }) =>
      iss === 'https://tenant-a.idp.example' ? issuers[0] : null;
    const r = await resolveTrustedIssuer({
      iss: 'https://tenant-a.idp.example',
      alg: 'RS256',
      // The resolver intentionally returns idp1's config for tenant-a's iss to
      // verify the confused-deputy guard fires.
      resolver: asyncResolver,
      ...ctx,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'issuer_not_trusted' } });
  });

  it('rejects when the resolver returns an issuer whose `issuer` field disagrees with iss', async () => {
    const lyingResolver = async () => ({ ...issuers[0], issuer: 'https://different.example.com' });
    const r = await resolveTrustedIssuer({
      iss: 'https://idp1.example.com',
      alg: 'RS256',
      resolver: lyingResolver,
      ...ctx,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'issuer_not_trusted' } });
  });

  it('rejects when the resolver returns a malformed config (non-HTTPS jwksUri)', async () => {
    const badResolver = async () => ({
      issuer: 'https://idp1.example.com',
      jwksUri: 'http://idp1.example.com/jwks.json',
    });
    const r = await resolveTrustedIssuer({
      iss: 'https://idp1.example.com',
      alg: 'RS256',
      resolver: badResolver,
      ...ctx,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'issuer_not_trusted' } });
  });

  it('rejects when the resolver throws', async () => {
    const throwingResolver = async () => {
      throw new Error('database is down');
    };
    const r = await resolveTrustedIssuer({
      iss: 'https://idp1.example.com',
      alg: 'RS256',
      resolver: throwingResolver,
      ...ctx,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'issuer_not_trusted' } });
  });
});

describe('selectJwk', () => {
  const jwks: JsonWebKeySet = {
    keys: [
      { kty: 'RSA', kid: 'r1', use: 'sig', n: 'aaa', e: 'AQAB' },
      { kty: 'RSA', kid: 'r2', use: 'sig', n: 'bbb', e: 'AQAB' },
      { kty: 'EC', kid: 'e1', use: 'sig', crv: 'P-256', x: 'xxx', y: 'yyy' },
    ],
  };

  it('picks the key matching the assertion kid', () => {
    const r = selectJwk(jwks, 'RS256' as EmaSupportedAlg, 'r2');
    expect(r.ok && r.value.kid).toBe('r2');
  });

  it('rejects when kid is provided but absent from JWKS', () => {
    const r = selectJwk(jwks, 'RS256' as EmaSupportedAlg, 'nope');
    expect(r).toMatchObject({ ok: false, error: { reason: 'no_matching_key' } });
  });

  it('rejects when no kid is given and multiple keys match the alg', () => {
    const r = selectJwk(jwks, 'RS256' as EmaSupportedAlg, undefined);
    expect(r).toMatchObject({ ok: false, error: { reason: 'no_matching_key' } });
  });

  it('picks the unique alg-compatible key when kid is absent', () => {
    const r = selectJwk(jwks, 'ES256' as EmaSupportedAlg, undefined);
    expect(r.ok && r.value.kid).toBe('e1');
  });

  it('matches an EC key only on the curve its algorithm names', () => {
    const curves: JsonWebKeySet = {
      keys: [
        { kty: 'EC', kid: 'p256', crv: 'P-256', x: 'x', y: 'y' },
        { kty: 'EC', kid: 'p384', crv: 'P-384', x: 'x', y: 'y' },
        { kty: 'EC', kid: 'nocrv', x: 'x', y: 'y' },
      ],
    };
    expect(selectJwk(curves, 'ES256', 'p384')).toMatchObject({ ok: false, error: { reason: 'no_matching_key' } });
    expect(selectJwk(curves, 'ES384', 'p256')).toMatchObject({ ok: false, error: { reason: 'no_matching_key' } });
    expect(selectJwk(curves, 'ES256', 'nocrv')).toMatchObject({ ok: false, error: { reason: 'no_matching_key' } });
    expect(selectJwk(curves, 'ES256', undefined)).toMatchObject({ ok: true, value: { kid: 'p256' } });
    expect(selectJwk(curves, 'ES384', undefined)).toMatchObject({ ok: true, value: { kid: 'p384' } });
  });

  it.each(['RS384', 'RS512', 'PS256'] as const)('selects an RSA key for %s', (alg) => {
    const r = selectJwk(
      { keys: [{ kty: 'RSA', kid: 'r', n: 'n', e: 'AQAB' }, ...jwks.keys!.slice(2)] },
      alg,
      undefined
    );
    expect(r).toMatchObject({ ok: true, value: { kid: 'r' } });
  });

  describe('AKP keys (RFC 9964)', () => {
    const akp = { kty: 'AKP', kid: 'pq', alg: 'ML-DSA-65', pub: 'cHVi' };

    it('selects an AKP key whose alg matches', () => {
      expect(selectJwk({ keys: [akp] }, 'ML-DSA-65', 'pq')).toMatchObject({ ok: true, value: { kid: 'pq' } });
    });

    it.each([
      ['without alg', { ...akp, alg: undefined }],
      ['for another parameter set', { ...akp, alg: 'ML-DSA-44' }],
      ['without pub', { ...akp, pub: undefined }],
      ['with an empty pub', { ...akp, pub: '' }],
      ['carrying the private seed', { ...akp, priv: 'c2VlZA' }],
      ['of another key type', { ...akp, kty: 'OKP' }],
    ])('rejects an AKP key %s', (_label, key) => {
      expect(selectJwk({ keys: [key] }, 'ML-DSA-65', 'pq')).toMatchObject({
        ok: false,
        error: { reason: 'no_matching_key' },
      });
    });

    it('never offers an RSA or EC key for ML-DSA, or an AKP key for a classical alg', () => {
      expect(selectJwk(jwks, 'ML-DSA-44', undefined)).toMatchObject({ ok: false });
      expect(selectJwk({ keys: [{ ...akp, alg: undefined }] }, 'RS256', undefined)).toMatchObject({ ok: false });
    });
  });
});

type GenerateKeyAlgorithm = Exclude<Parameters<SubtleCrypto['generateKey']>[0], string>;
type SignAlgorithm = Exclude<Parameters<SubtleCrypto['sign']>[0], string>;

describe('verifyIdJagSignature', () => {
  const encoder = new TextEncoder();
  const signingInput = encoder.encode('eyJhbGciOiJ0ZXN0In0.eyJzdWIiOiJ1c2VyIn0');

  const classical = {
    RS256: { gen: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, sign: { name: 'RSASSA-PKCS1-v1_5' } },
    RS384: { gen: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' }, sign: { name: 'RSASSA-PKCS1-v1_5' } },
    RS512: { gen: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' }, sign: { name: 'RSASSA-PKCS1-v1_5' } },
    PS256: { gen: { name: 'RSA-PSS', hash: 'SHA-256' }, sign: { name: 'RSA-PSS', saltLength: 32 } },
    ES256: { gen: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' } },
    ES384: { gen: { name: 'ECDSA', namedCurve: 'P-384' }, sign: { name: 'ECDSA', hash: 'SHA-384' } },
  } as const;

  async function signWith(gen: GenerateKeyAlgorithm, sign: SignAlgorithm) {
    const rsa = 'hash' in gen && !('namedCurve' in gen);
    const keyPair = (await crypto.subtle.generateKey(
      rsa ? { ...gen, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) } : gen,
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const signature = new Uint8Array(await crypto.subtle.sign(sign, keyPair.privateKey, signingInput));
    const jwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey;
    return { jwk, signature };
  }

  it.each(Object.keys(classical) as (keyof typeof classical)[])('verifies %s', async (alg) => {
    const { jwk, signature } = await signWith(classical[alg].gen, classical[alg].sign);
    await expect(verifyIdJagSignature({ alg, jwk, signingInput, signature })).resolves.toBe(true);
    signature[signature.length - 1] ^= 1;
    await expect(verifyIdJagSignature({ alg, jwk, signingInput, signature })).resolves.toBe(false);
  });

  it('does not verify an RS256 signature as RS384', async () => {
    const { jwk, signature } = await signWith(classical.RS256.gen, classical.RS256.sign);
    const { alg: _alg, ...unbound } = jwk;
    await expect(verifyIdJagSignature({ alg: 'RS384', jwk: unbound, signingInput, signature })).resolves.toBe(false);
  });

  describe.runIf(isJwtAlgorithmAvailable('ML-DSA-44'))('ML-DSA (RFC 9964)', () => {
    it.each(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const)('verifies %s with a public AKP JWK', async (alg) => {
      const keyPair = (await crypto.subtle.generateKey({ name: alg }, true, ['sign', 'verify'])) as CryptoKeyPair;
      const signature = new Uint8Array(await crypto.subtle.sign({ name: alg }, keyPair.privateKey, signingInput));
      const exported = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey & { pub: string };
      const jwk = { kty: 'AKP', alg, pub: exported.pub, use: 'sig', kid: 'pq' };
      await expect(verifyIdJagSignature({ alg, jwk, signingInput, signature })).resolves.toBe(true);
      signature[0] ^= 1;
      await expect(verifyIdJagSignature({ alg, jwk, signingInput, signature })).resolves.toBe(false);
    });

    it('verifies the RFC 9964 Appendix A.1 example JWS', async () => {
      const [header, payload, signature] = RFC9964_ML_DSA_44.jws.split('.');
      const verify = (input: string) =>
        verifyIdJagSignature({
          alg: 'ML-DSA-44',
          jwk: { ...RFC9964_ML_DSA_44.jwk },
          signingInput: encoder.encode(input),
          signature: base64UrlDecode(signature),
        });
      await expect(verify(`${header}.${payload}`)).resolves.toBe(true);
      await expect(verify(`${header}.${payload}x`)).resolves.toBe(false);
    });

    it('fails rather than throws when the key is for another parameter set', async () => {
      const [header, payload, signature] = RFC9964_ML_DSA_44.jws.split('.');
      await expect(
        verifyIdJagSignature({
          alg: 'ML-DSA-65',
          jwk: { ...RFC9964_ML_DSA_44.jwk, alg: 'ML-DSA-65' },
          signingInput: encoder.encode(`${header}.${payload}`),
          signature: base64UrlDecode(signature),
        })
      ).resolves.toBe(false);
    });
  });
});

describe('isJwtAlgorithmAvailable', () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'SubtleCrypto');
  afterEach(() => {
    if (original) Object.defineProperty(globalThis, 'SubtleCrypto', original);
  });

  function stubSubtleCrypto(value: unknown) {
    Object.defineProperty(globalThis, 'SubtleCrypto', { value, configurable: true, writable: true });
  }

  it('always reports the classical algorithms', () => {
    stubSubtleCrypto(undefined);
    for (const alg of ['RS256', 'RS384', 'RS512', 'PS256', 'ES256', 'ES384'] as const) {
      expect(isJwtAlgorithmAvailable(alg)).toBe(true);
    }
  });

  it('reports ML-DSA unavailable when SubtleCrypto.supports is missing, as on a Worker without the flag', () => {
    stubSubtleCrypto({});
    expect(isJwtAlgorithmAvailable('ML-DSA-44')).toBe(false);
  });

  it('asks SubtleCrypto.supports about verify for ML-DSA', () => {
    const calls: unknown[][] = [];
    stubSubtleCrypto({
      supports: (...args: unknown[]) => {
        calls.push(args);
        return args[1] !== 'ML-DSA-87';
      },
    });
    expect(isJwtAlgorithmAvailable('ML-DSA-65')).toBe(true);
    expect(isJwtAlgorithmAvailable('ML-DSA-87')).toBe(false);
    expect(calls).toEqual([
      ['verify', 'ML-DSA-65'],
      ['verify', 'ML-DSA-87'],
    ]);
  });

  it('reports ML-DSA unavailable when SubtleCrypto.supports throws', () => {
    stubSubtleCrypto({
      supports: () => {
        throw new TypeError('unknown');
      },
    });
    expect(isJwtAlgorithmAvailable('ML-DSA-44')).toBe(false);
  });
});

describe('validateIdJagClaims', () => {
  it('accepts a fully valid claim set', () => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims }, ...claimsArgs });
    expect(r.ok).toBe(true);
  });

  it('uses the configured resource when the optional resource claim is omitted', () => {
    const { resource: _omit, ...claimsWithoutResource } = validClaims;
    const r = validateIdJagClaims({ rawClaims: claimsWithoutResource, ...claimsArgs });
    expect(r).toMatchObject({
      ok: true,
      value: {
        resource: claimsArgs.configuredResource,
        claims: { resource: claimsArgs.configuredResource },
      },
    });
  });

  it('rejects a present but empty resource claim', () => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims, resource: '' }, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_claim', claim: 'resource' } });
  });

  it('rejects missing required claims with the claim name', () => {
    const { sub: _omit, ...rest } = validClaims;
    const r = validateIdJagClaims({ rawClaims: rest, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_claim', claim: 'sub' } });
  });

  it('rejects aud mismatch', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, aud: 'https://other.example.com' },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'aud_mismatch' } });
  });

  it('accepts aud as a single-element array containing the expected audience', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, aud: ['https://as.example.com'] },
      ...claimsArgs,
    });
    expect(r.ok).toBe(true);
  });

  it.each([
    [['https://as.example.com', 'https://other.example.com'], 'invalid_claim'],
    [['https://as.example.com', 'https://as.example.com'], 'invalid_claim'],
    [[], 'invalid_claim'],
    [['https://as.example.com', 42], 'invalid_claim'],
    [['https://other.example.com'], 'aud_mismatch'],
  ])('rejects unsupported aud array %j', (aud, reason) => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims, aud }, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason } });
  });

  it.each([
    ['authorization_details', []],
    ['cnf', { jkt: 'thumbprint' }],
  ])('fails closed when unsupported %s is present', (claim, value) => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims, [claim]: value }, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason: 'unsupported_claim', claim } });
  });

  it('rejects client_id mismatch', () => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims, client_id: 'other' }, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason: 'client_id_mismatch' } });
  });

  it('rejects invalid resource URI', () => {
    const r = validateIdJagClaims({ rawClaims: { ...validClaims, resource: 'not a url' }, ...claimsArgs });
    expect(r).toMatchObject({ ok: false, error: { reason: 'resource_invalid' } });
  });

  it('rejects resource that does not match the configured one', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, resource: 'https://attacker.example.com' },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'resource_mismatch' } });
  });

  it('rejects a self-issued ID-JAG, whose iss is this server (ID-JAG §9.3)', () => {
    const self = 'https://as.example.com';
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, iss: self },
      ...claimsArgs,
      trustedIssuer: { ...trustedIssuer, issuer: self },
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'self_issued', iss: self } });
    expect(emaErrorToWire({ reason: 'self_issued', iss: self })).toEqual({
      code: 'invalid_grant',
      message: 'Invalid assertion',
    });
  });

  describe('resource claim as an array (ID-JAG §3.1)', () => {
    it('accepts an array naming the configured resource and reports the entry that matched', () => {
      const r = validateIdJagClaims({
        rawClaims: { ...validClaims, resource: ['https://other.example.com', 'https://mcp.example.com'] },
        ...claimsArgs,
      });
      expect(r).toMatchObject({
        ok: true,
        value: { resource: 'https://mcp.example.com', claims: { resource: 'https://mcp.example.com' } },
      });
    });

    it('rejects an array that names only other resources', () => {
      const got = ['https://other.example.com', 'https://another.example.com'];
      const r = validateIdJagClaims({ rawClaims: { ...validClaims, resource: got }, ...claimsArgs });
      expect(r).toMatchObject({ ok: false, error: { reason: 'resource_mismatch', got } });
    });

    it.each([[[]], [['https://mcp.example.com', 42]], [['https://mcp.example.com', '']], [{}], [7]])(
      'rejects a resource claim of %j as invalid',
      (resource) => {
        const r = validateIdJagClaims({ rawClaims: { ...validClaims, resource }, ...claimsArgs });
        expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_claim', claim: 'resource' } });
      }
    );

    it('rejects an array with an entry that is not a resource URI', () => {
      const r = validateIdJagClaims({
        rawClaims: { ...validClaims, resource: ['https://mcp.example.com', 'https://mcp.example.com/#frag'] },
        ...claimsArgs,
      });
      expect(r).toMatchObject({ ok: false, error: { reason: 'resource_invalid' } });
    });

    it('reports expiry before resolving or matching resource claims', () => {
      const resolve = vi.fn(() => 'https://mcp.example.com');
      const r = validateIdJagClaims({
        rawClaims: {
          ...validClaims,
          resource: ['https://other.example.com', 'https://another.example.com'],
          exp: claimsArgs.now - claimsArgs.clockSkewSeconds - 1,
        },
        ...claimsArgs,
        configuredResource: resolve,
      });
      expect(r).toMatchObject({ ok: false, error: { reason: 'expired' } });
      expect(resolve).not.toHaveBeenCalled();
    });
  });

  describe('optional identity claims', () => {
    it('passes well-typed tenant, aud_tenant, aud_sub, sub_id, auth_time, acr and amr through', () => {
      const extra = {
        tenant: 'acme',
        aud_tenant: 'acme-mcp',
        aud_sub: 'local-42',
        sub_id: { format: 'email', email: 'user@acme.example' },
        auth_time: 1_999_999_000,
        acr: 'urn:mace:incommon:iap:silver',
        amr: ['pwd', 'mfa'],
      };
      const r = validateIdJagClaims({ rawClaims: { ...validClaims, ...extra }, ...claimsArgs });
      expect(r).toMatchObject({ ok: true, value: { claims: extra, ignoredClaims: [] } });
    });

    it.each([
      ['tenant', 42],
      ['tenant', ''],
      ['aud_tenant', ['acme']],
      ['aud_sub', null],
      ['acr', 2],
      ['amr', 'pwd'],
      ['amr', ['pwd', 1]],
      ['auth_time', '1999999000'],
      ['auth_time', 1.5],
      ['sub_id', 'user@acme.example'],
      ['sub_id', { email: 'user@acme.example' }],
      ['sub_id', [{ format: 'email' }]],
    ])('accepts the assertion but drops %s of %j', (claim, value) => {
      const r = validateIdJagClaims({ rawClaims: { ...validClaims, [claim]: value }, ...claimsArgs });
      expect(r).toMatchObject({ ok: true, value: { ignoredClaims: [claim] } });
      expect(r.ok && claim in r.value.claims).toBe(false);
    });

    it('drops only the malformed claims and keeps the rest', () => {
      const r = validateIdJagClaims({
        rawClaims: { ...validClaims, tenant: 'acme', amr: 'pwd', acr: 2, department: 42 },
        ...claimsArgs,
      });
      expect(r).toMatchObject({
        ok: true,
        value: { ignoredClaims: ['acr', 'amr'], claims: { tenant: 'acme', department: 42 } },
      });
      expect(r.ok && ('amr' in r.value.claims || 'acr' in r.value.claims)).toBe(false);
    });
  });

  it('rejects expired assertions beyond clock-skew tolerance', () => {
    // claimsArgs.clockSkewSeconds = 60, so the assertion must be > 60s past exp.
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, exp: claimsArgs.now - 120 },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'expired' } });
  });

  it('accepts assertions within clock-skew tolerance of exp (RFC 7523 §3 rule 4)', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, exp: claimsArgs.now - 10 },
      ...claimsArgs,
    });
    expect(r.ok).toBe(true);
  });

  it('rejects iat too far in the future', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, iat: claimsArgs.now + 1000 },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'iat_in_future' } });
  });

  it('rejects nbf too far in the future', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, nbf: claimsArgs.now + 1000 },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'nbf_in_future' } });
  });

  it('rejects assertions whose lifetime exceeds the maximum', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, iat: 1_000_000_000, exp: 1_999_999_999 },
      ...claimsArgs,
      now: 1_500_000_000,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'lifetime_too_long' } });
  });

  it('rejects malformed scope grammar', () => {
    const r = validateIdJagClaims({
      rawClaims: { ...validClaims, scope: 'valid bad\x01token' },
      ...claimsArgs,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_claim', claim: 'scope' } });
  });
});

describe('parseEmaScopeParam', () => {
  it('returns the assertion scopes when scope param is omitted', () => {
    const r = parseEmaScopeParam(undefined, ['read', 'write']);
    expect(r).toMatchObject({ ok: true, value: ['read', 'write'] });
  });

  it('parses a space-separated string', () => {
    const r = parseEmaScopeParam('read write', ['read', 'write']);
    expect(r).toMatchObject({ ok: true, value: ['read', 'write'] });
  });

  it('downscopes to the intersection with assertion scopes', () => {
    const r = parseEmaScopeParam('read admin', ['read', 'write']);
    expect(r).toMatchObject({ ok: true, value: ['read'] });
  });

  it('rejects malformed scope', () => {
    const r = parseEmaScopeParam('bad\x01scope', []);
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_scope_param' } });
  });

  it('rejects non-string non-array values', () => {
    const r = parseEmaScopeParam(42, []);
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_scope_param' } });
  });
});

describe('validateEmaMapperResult', () => {
  it('null is mapper_denied', () => {
    expect(validateEmaMapperResult(null)).toMatchObject({ ok: false, error: { reason: 'mapper_denied' } });
  });

  it('rejects userId with ":" separator', () => {
    const r = validateEmaMapperResult({ userId: 'a:b', scope: [], props: {} });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_user' } });
  });

  it('rejects empty userId', () => {
    const r = validateEmaMapperResult({ userId: '', scope: [], props: {} });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_user' } });
  });

  it('rejects non-array scope', () => {
    const r = validateEmaMapperResult({ userId: 'u', scope: 'read', props: {} });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_scope' } });
  });

  it('rejects malformed scope tokens', () => {
    const r = validateEmaMapperResult({ userId: 'u', scope: ['bad\x01'], props: {} });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_scope' } });
  });

  it('rejects when props is missing', () => {
    const r = validateEmaMapperResult({ userId: 'u', scope: [] });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_props' } });
  });

  it('rejects when accessTokenTTL is non-positive', () => {
    const r = validateEmaMapperResult({ userId: 'u', scope: [], props: {}, accessTokenTTL: -1 });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_ttl' } });
  });

  it('returns the validated mapper output on success', () => {
    const r = validateEmaMapperResult({ userId: 'u', scope: ['read'], props: { x: 1 }, accessTokenTTL: 600 });
    expect(r.ok && r.value.userId).toBe('u');
    expect(r.ok && r.value.scope).toEqual(['read']);
    expect(r.ok && r.value.accessTokenTTL).toBe(600);
  });
});

describe('computeEmaAccessTokenTTL', () => {
  it('uses the configured default TTL regardless of the assertion remaining lifetime', () => {
    const r = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: 3600,
      assertionExp: 2_000_000_000,
      mapperTtl: undefined,
      now: 1_999_999_700,
      clockSkewSeconds: 60,
      minTtlSeconds: 60,
    });
    // Assertion has 300s left but the issued access token follows the AS's
    // configured TTL (3600s) — the assertion is a one-shot grant, not a
    // lifetime cap on the token.
    expect(r).toMatchObject({ ok: true, value: 3600 });
  });

  it('uses the mapper-supplied TTL when provided', () => {
    const r = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: 3600,
      assertionExp: 2_000_000_000,
      mapperTtl: 86_400,
      now: 1_999_999_700,
      clockSkewSeconds: 60,
      minTtlSeconds: 60,
    });
    expect(r).toMatchObject({ ok: true, value: 86_400 });
  });

  it('rejects with assertion_expired_after_processing once exp plus the clock skew has passed', () => {
    const r = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: 3600,
      assertionExp: 1_999_999_700,
      mapperTtl: undefined,
      now: 1_999_999_800,
      clockSkewSeconds: 60,
      minTtlSeconds: 60,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'assertion_expired_after_processing' } });
  });

  it('accepts an assertion past exp but within the clock skew claim validation allowed', () => {
    const base = {
      configuredDefaultSeconds: 3600,
      assertionExp: 1_999_999_700,
      mapperTtl: undefined,
      minTtlSeconds: 60,
    };
    expect(computeEmaAccessTokenTTL({ ...base, now: 1_999_999_730, clockSkewSeconds: 60 })).toMatchObject({
      ok: true,
      value: 3600,
    });
    expect(computeEmaAccessTokenTTL({ ...base, now: 1_999_999_760, clockSkewSeconds: 60 })).toMatchObject({
      ok: false,
    });
    expect(computeEmaAccessTokenTTL({ ...base, now: 1_999_999_700, clockSkewSeconds: 0 })).toMatchObject({
      ok: false,
    });
  });

  it('rejects a mapper-supplied TTL below the storable minimum', () => {
    const r = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: 3600,
      assertionExp: 2_000_000_000,
      mapperTtl: 30, // below KV's 60s minimum
      now: 1_999_999_700,
      clockSkewSeconds: 60,
      minTtlSeconds: 60,
    });
    expect(r).toMatchObject({ ok: false, error: { reason: 'invalid_mapped_ttl' } });
  });
});

describe('emaErrorToWire', () => {
  it('maps resource errors to invalid_target', () => {
    expect(emaErrorToWire({ reason: 'resource_invalid', resource: 'x' })).toMatchObject({ code: 'invalid_target' });
    expect(emaErrorToWire({ reason: 'resource_mismatch', expected: 'a', got: 'b' })).toMatchObject({
      code: 'invalid_target',
    });
  });

  it('maps assertion-missing to invalid_request', () => {
    expect(emaErrorToWire({ reason: 'assertion_missing' })).toMatchObject({ code: 'invalid_request' });
  });

  it('maps scope-param errors to invalid_request', () => {
    expect(emaErrorToWire({ reason: 'invalid_scope_param' })).toMatchObject({ code: 'invalid_request' });
  });

  it('keeps "Invalid assertion" as the default invalid_grant message', () => {
    expect(emaErrorToWire({ reason: 'signature_failed' })).toMatchObject({
      code: 'invalid_grant',
      message: 'Invalid assertion',
    });
  });

  it('maps mapper_threw to invalid_grant with the same message as mapper_denied', () => {
    const threwWire = emaErrorToWire({ reason: 'mapper_threw' });
    const deniedWire = emaErrorToWire({ reason: 'mapper_denied' });
    expect(threwWire).toEqual({ code: 'invalid_grant', message: 'Assertion was not authorized' });
    expect(threwWire).toEqual(deniedWire);
  });
});

describe('createDefaultJwksProvider', () => {
  const source = { issuer: 'https://idp.example.com', jwksUri: 'https://idp.example.com/jwks.json' };
  const keySet = (kid: string) => Response.json({ keys: [{ kty: 'RSA', kid, n: 'n', e: 'AQAB' }] });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("lets Cloudflare's HTTP cache answer a normal fetch but not a refresh", async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => keySet('k1'));
    const provider = createDefaultJwksProvider();

    await provider.fetch(source, { forceRefresh: false, now: 1_000 });
    await provider.fetch(source, { forceRefresh: true, now: 1_031 });

    const [normal, refresh] = fetchMock.mock.calls.map(([, init]) => init as RequestInit & { cf?: unknown });
    expect(normal.cf).toEqual({ cacheEverything: true });
    expect(normal.cache).toBeUndefined();
    expect(refresh.cache).toBe('no-store');
    expect(refresh.cf).toBeUndefined();
  });

  it('retries a refresh without the cache option on a runtime that rejects it', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      // What workerd throws before the cache_option_enabled compatibility date: a plain Error.
      if ((init as RequestInit).cache)
        throw new Error("The 'cache' field on 'RequestInitializerDict' is not implemented.");
      return keySet('k2');
    });
    const provider = createDefaultJwksProvider();

    const refreshed = await provider.fetch(source, { forceRefresh: true, now: 1_000 });

    expect(refreshed).toMatchObject({ ok: true, value: { keys: [{ kid: 'k2' }] } });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const fallback = fetchMock.mock.calls[1][1] as RequestInit & { cf?: unknown };
    expect(fallback.cache).toBeUndefined();
    expect(fallback.cf).toBeUndefined();
  });

  it('does not retry a refresh that failed for another reason', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Network connection lost.'));
    const provider = createDefaultJwksProvider();

    await expect(provider.fetch(source, { forceRefresh: true, now: 1_000 })).resolves.toMatchObject({
      ok: false,
      error: { reason: 'jwks_fetch_failed' },
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('refuses an oversized response whose stream fails to cancel', async () => {
    const cancel = vi.fn(() => {
      throw new Error('cancel failed');
    });
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => controller.enqueue(new Uint8Array(11)),
      cancel,
    });
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(body));
    const provider = createDefaultJwksProvider({ maxSizeBytes: 10 });

    await expect(provider.fetch(source, { forceRefresh: false, now: 1_000 })).resolves.toMatchObject({
      ok: false,
      error: { reason: 'jwks_fetch_failed' },
    });
    expect(cancel).toHaveBeenCalledTimes(1);
    // An unhandled rejection from the failed cancel would surface here and fail the run.
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

  it('starts the refresh cool-down after a failed refresh, serving the cached set meanwhile', async () => {
    let up = true;
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => (up ? keySet('k1') : new Response('down', { status: 503 })));
    const provider = createDefaultJwksProvider();

    const initial = await provider.fetch(source, { forceRefresh: false, now: 1_000 });
    up = false;
    await expect(provider.fetch(source, { forceRefresh: true, now: 1_031 })).resolves.toMatchObject({
      ok: false,
      error: { reason: 'jwks_fetch_failed', status: 503 },
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    for (const now of [1_032, 1_045, 1_060]) {
      const during = await provider.fetch(source, { forceRefresh: true, now });
      expect(during.ok && initial.ok && during.value === initial.value).toBe(true);
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await provider.fetch(source, { forceRefresh: true, now: 1_061 });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

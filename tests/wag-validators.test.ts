/**
 * Unit tests for the pure Workload Authorization Grant validators in `src/wag/`.
 * The full grant is exercised through the token endpoint in `oauth-wag.test.ts`.
 */

import { describe, expect, it } from 'vitest';

import { WAG_NICKNAME_MAX_LENGTH } from '../src/wag/constants';
import { wagErrorToWire } from '../src/wag/result';
import type { WagRegistration } from '../src/wag/types';
import {
  acceptsWagJwtType,
  capWagAccessTokenTTL,
  deriveWagAgent,
  isWagJwtType,
  isWellFormedWagRegistration,
  matchWagRegistration,
  peekAssertionJwtType,
  validateWagClaims,
  validateWagHeader,
  validateWagMapperResult,
  wagReplayScope,
} from '../src/wag/validators';

const ISSUER = 'https://identity.example';
const AS = 'https://auth.example.com';
const NOW = 1_800_000_000;

function claims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { iss: ISSUER, sub: 'agent/1', aud: [AS], iat: NOW, exp: NOW + 60, jti: 'j1', ...overrides };
}

function validate(rawClaims: Record<string, unknown>, registration: WagRegistration = { issuer: ISSUER }) {
  return validateWagClaims({
    rawClaims,
    registration,
    expectedAudiences: [AS, `${AS}/oauth/token`],
    now: NOW,
    clockSkewSeconds: 60,
    maxAssertionLifetimeSeconds: 600,
  });
}

describe('typ', () => {
  it.each(['oauth-wag+jwt', 'OAUTH-WAG+JWT', 'application/oauth-wag+jwt', 'Application/OAuth-Wag+Jwt'])(
    'accepts %s',
    (typ) => expect(isWagJwtType(typ)).toBe(true)
  );

  it.each(['JWT', 'oauth-id-jag+jwt', 'text/oauth-wag+jwt', '', undefined, 1])('rejects %s', (typ) =>
    expect(isWagJwtType(typ)).toBe(false)
  );

  it('peeks a typ without verifying, and returns nothing for garbage', () => {
    const header = btoa(JSON.stringify({ typ: 'oauth-wag+jwt' })).replace(/=/g, '');
    expect(peekAssertionJwtType(`${header}.e30.c2ln`, 16_384)).toBe('oauth-wag+jwt');
    expect(peekAssertionJwtType('not a jwt', 16_384)).toBeUndefined();
    expect(peekAssertionJwtType(undefined, 16_384)).toBeUndefined();
  });

  it('validates the header’s alg, leaving typ to the registration', () => {
    expect(validateWagHeader({ typ: 'oauth-wag+jwt', alg: 'ES256', kid: 'k' })).toEqual({
      ok: true,
      value: { alg: 'ES256', kid: 'k', typ: 'oauth-wag+jwt' },
    });
    expect(validateWagHeader({ typ: 'oauth-wag+jwt', alg: 'none' })).toMatchObject({ ok: false });
    expect(validateWagHeader({ typ: 'oauth-wag+jwt', alg: 'HS256' })).toMatchObject({
      error: { reason: 'invalid_alg' },
    });
  });

  it('accepts oauth-wag+jwt by default, and other types only when the registration lists them', () => {
    expect(acceptsWagJwtType({ issuer: ISSUER }, 'application/OAUTH-WAG+JWT')).toBe(true);
    expect(acceptsWagJwtType({ issuer: ISSUER }, 'JWT')).toBe(false);
    expect(acceptsWagJwtType({ issuer: ISSUER, typ: ['JWT'] }, 'jwt')).toBe(true);
    expect(acceptsWagJwtType({ issuer: ISSUER, typ: ['JWT'] }, 'oauth-wag+jwt')).toBe(false);
    expect(acceptsWagJwtType({ issuer: ISSUER }, undefined)).toBe(false);
  });
});

describe('registrations', () => {
  it.each<[string, unknown]>([
    ['an http issuer', { issuer: 'http://identity.example' }],
    ['a tenant without a value', { issuer: ISSUER, tenant: { claim: 'tenant' } }],
    ['a JWKS without keys', { issuer: ISSUER, jwks: {} }],
    ['an http JWKS URL', { issuer: ISSUER, jwksUri: 'http://identity.example/jwks' }],
    ['an HMAC algorithm', { issuer: ISSUER, algorithms: ['HS256'] }],
    ['no algorithms', { issuer: ISSUER, algorithms: [] }],
    ['an empty typ list', { issuer: ISSUER, typ: [] }],
    ['an empty typ', { issuer: ISSUER, typ: [''] }],
  ])('rejects %s', (_, registration) => expect(isWellFormedWagRegistration(registration)).toBe(false));

  it('matches exactly one registration', () => {
    const result = matchWagRegistration({
      iss: ISSUER,
      rawClaims: claims(),
      registrations: [{ issuer: ISSUER }, { issuer: 'https://other.example' }],
      alg: 'ES256',
    });
    expect(result).toEqual({ ok: true, value: { issuer: ISSUER } });
  });

  it('matches a shared issuer by its tenant claim', () => {
    const registrations = [
      { issuer: ISSUER, tenant: { claim: 'tenant', value: 'a' } },
      { issuer: ISSUER, tenant: { claim: 'tenant', value: 'b' } },
    ];
    const match = (tenant?: string) =>
      matchWagRegistration({ iss: ISSUER, rawClaims: claims({ tenant }), registrations, alg: 'ES256' });
    expect(match('b')).toMatchObject({ ok: true, value: { tenant: { value: 'b' } } });
    expect(match('c')).toMatchObject({ error: { reason: 'issuer_not_trusted' } });
    expect(match(undefined)).toMatchObject({ error: { reason: 'issuer_not_trusted' } });
  });

  it('checks the shape of only the registrations a grant matches', () => {
    const registrations = [
      { issuer: ISSUER, tenant: { claim: 'tenant', value: '' } },
      { issuer: 'http://not-https.example' },
      { issuer: ISSUER, tenant: { claim: 'tenant', value: 'a' } },
    ];
    const match = (tenant: string) =>
      matchWagRegistration({ iss: ISSUER, rawClaims: claims({ tenant }), registrations, alg: 'ES256' });
    expect(match('a')).toMatchObject({ ok: true });
    const malformedMatch = matchWagRegistration({
      iss: ISSUER,
      rawClaims: claims(),
      registrations: [{ issuer: ISSUER, jwksUri: 'http://insecure.example' }],
      alg: 'ES256',
    });
    expect(malformedMatch).toMatchObject({ error: { reason: 'invalid_registration' } });
  });

  it('fails closed when a grant matches more than one registration', () => {
    const result = matchWagRegistration({
      iss: ISSUER,
      rawClaims: claims({ tenant: 'a' }),
      registrations: [{ issuer: ISSUER }, { issuer: ISSUER, tenant: { claim: 'tenant', value: 'a' } }],
      alg: 'ES256',
    });
    expect(result).toMatchObject({ error: { reason: 'ambiguous_registration', count: 2 } });
  });

  it('enforces the registration’s algorithms, ES256 by default', () => {
    const match = (registration: WagRegistration) =>
      matchWagRegistration({ iss: ISSUER, rawClaims: claims(), registrations: [registration], alg: 'RS256' });
    expect(match({ issuer: ISSUER })).toMatchObject({ error: { reason: 'invalid_alg' } });
    expect(match({ issuer: ISSUER, algorithms: ['RS256'] })).toMatchObject({ ok: true });
  });
});

describe('claims', () => {
  it('accepts the issuer or the token endpoint as audience, as a string or one-element array', () => {
    expect(validate(claims({ aud: AS }))).toMatchObject({ ok: true });
    expect(validate(claims({ aud: [`${AS}/oauth/token`] }))).toMatchObject({ ok: true });
    expect(validate(claims({ aud: ['https://elsewhere'] }))).toMatchObject({ error: { reason: 'aud_mismatch' } });
    expect(validate(claims({ aud: [AS, AS] }))).toMatchObject({ error: { reason: 'invalid_claim', claim: 'aud' } });
  });

  it('re-checks the tenant after the signature', () => {
    const registration = { issuer: ISSUER, tenant: { claim: 'tenant', value: 'a' } };
    expect(validate(claims({ tenant: 'a' }), registration)).toMatchObject({ ok: true });
    expect(validate(claims({ tenant: 'b' }), registration)).toMatchObject({ error: { reason: 'issuer_not_trusted' } });
  });

  it('applies clock skew to exp, iat and nbf, and caps the lifetime', () => {
    expect(validate(claims({ exp: NOW - 30 }))).toMatchObject({ ok: true });
    expect(validate(claims({ exp: NOW - 60 }))).toMatchObject({ error: { reason: 'expired' } });
    expect(validate(claims({ iat: NOW + 61, exp: NOW + 120 }))).toMatchObject({ error: { reason: 'iat_in_future' } });
    expect(validate(claims({ nbf: NOW + 61 }))).toMatchObject({ error: { reason: 'nbf_in_future' } });
    expect(validate(claims({ exp: NOW + 600 }))).toMatchObject({ ok: true });
    expect(validate(claims({ exp: NOW + 661 }))).toMatchObject({ error: { reason: 'lifetime_too_long' } });
  });

  it('takes NumericDates with fractions, as JWT allows, and nothing that is not a finite number', () => {
    const fractional = validate(claims({ iat: NOW + 0.125, nbf: NOW - 0.5, exp: NOW + 60.125 }));
    expect(fractional).toMatchObject({ ok: true, value: { claims: { iat: NOW + 0.125, exp: NOW + 60.125 } } });
    // The comparisons keep the fraction: half a second past the skew is still too late.
    expect(validate(claims({ exp: NOW - 60.5 }))).toMatchObject({ error: { reason: 'expired' } });
    for (const exp of [Number.POSITIVE_INFINITY, Number.NaN, -1, `${NOW + 60}`, null]) {
      expect(validate(claims({ exp }))).toMatchObject({ error: { reason: 'invalid_claim', claim: 'exp' } });
    }
  });

  it('keeps nickname for display only: truncated, and dropped when not a string', () => {
    const long = 'n'.repeat(100);
    const result = validate(claims({ nickname: long }));
    expect(result.ok && result.value.claims.nickname).toHaveLength(WAG_NICKNAME_MAX_LENGTH);
    const dropped = validate(claims({ nickname: { evil: true } }));
    expect(dropped.ok && 'nickname' in dropped.value.claims).toBe(false);
  });

  it('passes unknown claims through and reads the scope claim', () => {
    const result = validate(claims({ scope: 'tickets:read tickets:write', workspace: 'w1' }));
    expect(result).toMatchObject({
      ok: true,
      value: { claims: { workspace: 'w1' }, assertionScopes: ['tickets:read', 'tickets:write'] },
    });
    expect(validate(claims({ scope: 'bad"scope' }))).toMatchObject({ error: { reason: 'invalid_claim' } });
  });

  it('fails closed on proof-of-possession claims it cannot honor', () => {
    expect(validate(claims({ cnf: {} }))).toMatchObject({ error: { reason: 'unsupported_claim', claim: 'cnf' } });
  });
});

describe('agent identity', () => {
  it('derives a storage-safe user ID that is stable per issuer, tenant and subject', async () => {
    const validated = validate(claims({ sub: 'wimse://identity.example/agent:with:colons' }));
    if (!validated.ok) throw new Error('setup');
    const plain = await deriveWagAgent(validated.value.claims, { issuer: ISSUER });
    const again = await deriveWagAgent(validated.value.claims, { issuer: ISSUER });
    const tenanted = await deriveWagAgent(validated.value.claims, {
      issuer: ISSUER,
      tenant: { claim: 'tenant', value: 'a' },
    });
    expect(plain.userId).toMatch(/^wag-[A-Za-z0-9_-]+$/);
    expect(plain.userId).toBe(again.userId);
    expect(tenanted.userId).not.toBe(plain.userId);
    expect(tenanted.tenant).toBe('a');
  });

  it('scopes replay detection to the registration', () => {
    expect(wagReplayScope({ issuer: ISSUER })).toBe(ISSUER);
    expect(wagReplayScope({ issuer: ISSUER, tenant: { claim: 'tenant', value: 'a' } })).toBe(`${ISSUER}\ntenant=a`);
  });
});

describe('mapper results', () => {
  it('accepts a scope list and props, and refuses null', () => {
    expect(validateWagMapperResult({ scope: ['read'], props: {} })).toMatchObject({ ok: true });
    expect(validateWagMapperResult(null)).toMatchObject({ error: { reason: 'mapper_denied' } });
    expect(validateWagMapperResult({ scope: ['bad"'], props: {} })).toMatchObject({
      error: { reason: 'invalid_mapped_scope' },
    });
    expect(validateWagMapperResult({ scope: [] })).toMatchObject({ error: { reason: 'invalid_mapped_props' } });
    expect(validateWagMapperResult({ scope: [], props: {}, accessTokenTTL: 1.5 })).toMatchObject({
      error: { reason: 'invalid_mapped_ttl' },
    });
  });
});

describe('access token lifetime', () => {
  const now = 1_800_000_000;
  const cap = (ttl: number, grantExpiresIn: number) =>
    capWagAccessTokenTTL({ ttl, assertionExp: now + grantExpiresIn, now, minTtlSeconds: 60 });

  it('leaves a lifetime alone when the token ends within five minutes of its grant', () => {
    expect(cap(300, 45)).toBe(300);
    expect(cap(345, 45)).toBe(345);
    expect(cap(120, 600)).toBe(120);
  });

  it('cuts a longer lifetime down to the grant’s remaining life plus five minutes', () => {
    expect(cap(3600, 45)).toBe(345);
    expect(cap(3600, 600)).toBe(900);
    // A grant accepted in the clock skew just after its `exp` has no life left.
    expect(cap(300, -30)).toBe(270);
  });

  it('never goes below the shortest lifetime storage can hold', () => {
    expect(cap(300, -600)).toBe(60);
  });

  it('gives whole seconds when the grant’s expiry has a fraction', () => {
    expect(cap(3600, 45.75)).toBe(345);
    expect(cap(300, -30.5)).toBe(269);
  });
});

describe('wire errors', () => {
  it('reports every assertion failure as the same generic invalid_grant', () => {
    for (const error of [
      { reason: 'ambiguous_registration', iss: ISSUER, count: 2 } as const,
      { reason: 'discovery_failed', issuer: ISSUER } as const,
      { reason: 'issuer_not_trusted', iss: ISSUER } as const,
      { reason: 'signature_failed' } as const,
    ]) {
      expect(wagErrorToWire(error)).toEqual({ code: 'invalid_grant', message: 'Invalid assertion' });
    }
    expect(wagErrorToWire({ reason: 'resource_mismatch', expected: 'a', got: 'b' }).code).toBe('invalid_target');
  });
});

/**
 * Pure validators for the experimental Workload Authorization Grant (WAG).
 *
 * Each function performs one well-defined check and returns `Result`. No I/O and no clock:
 * `now` is passed in. Composed by `OAuthProviderImpl.runWagPipeline` in `src/oauth-provider.ts`.
 * Checks that are identical for ID-JAG (scope grammar and downscoping, TTL) are reused from
 * `src/ema/validators.ts` rather than repeated here.
 */

import { isValidOAuthScopeToken } from '../oauth-capabilities';
import { EMA_SUPPORTED_JWT_ALGORITHMS, type EmaSupportedAlg } from '../ema/constants';
import { parseIdJag } from '../ema/parser';
import { err, ok, type Result } from '../ema/result';
import {
  WAG_DEFAULT_JWT_ALGORITHMS,
  WAG_JWT_TYPE,
  WAG_MAX_ACCESS_TOKEN_OUTLIVES_GRANT_SECONDS,
  WAG_NICKNAME_MAX_LENGTH,
  WAG_USER_ID_PREFIX,
} from './constants';
import type { WagValidationError } from './result';
import type { ValidatedWag, WagAgent, WagClaims, WagClaimsMapperResult, WagRegistration } from './types';

// ─── Header ───────────────────────────────────────────────────────────────────

/**
 * Normalize a JOSE `typ` for comparison. RFC 7515 §4.1.9: media type names are
 * case-insensitive, and a `typ` without a `/` is read as if `application/` preceded it.
 */
function normalizeJwtType(typ: string): string {
  const lower = typ.toLowerCase();
  return lower.startsWith('application/') ? lower.slice('application/'.length) : lower;
}

/** Whether a `typ` header value names a WAG. */
export function isWagJwtType(typ: unknown): boolean {
  return typeof typ === 'string' && normalizeJwtType(typ) === WAG_JWT_TYPE;
}

/**
 * Whether a grant's `typ` is one its registration accepts: `oauth-wag+jwt` unless the
 * registration lists others, compared as media types.
 */
export function acceptsWagJwtType(registration: WagRegistration, typ: unknown): boolean {
  if (typeof typ !== 'string') return false;
  const accepted = registration.typ ?? [WAG_JWT_TYPE];
  return accepted.some((value) => normalizeJwtType(value) === normalizeJwtType(typ));
}

/**
 * Read an assertion's `typ` header without verifying anything. Used only to choose between the
 * ID-JAG and WAG pipelines, each of which then enforces its own `typ` and signature.
 */
export function peekAssertionJwtType(assertion: unknown, maxBytes: number): string | undefined {
  if (typeof assertion !== 'string') return undefined;
  const parsed = parseIdJag(assertion, maxBytes);
  if (!parsed.ok) return undefined;
  const typ = parsed.value.header.typ;
  return typeof typ === 'string' ? typ : undefined;
}

/**
 * Validate a WAG's JOSE header: `alg` must be a supported asymmetric one. The `typ` is returned
 * for `acceptsWagJwtType` to check once the grant's registration is known.
 */
export function validateWagHeader(
  header: Record<string, unknown>
): Result<{ alg: EmaSupportedAlg; kid?: string; typ: unknown }, WagValidationError> {
  const alg = header.alg;
  if (typeof alg !== 'string' || !EMA_SUPPORTED_JWT_ALGORITHMS.has(alg as EmaSupportedAlg)) {
    return err({ reason: 'invalid_alg', got: alg });
  }
  const kid = typeof header.kid === 'string' && header.kid.length > 0 ? header.kid : undefined;
  return ok({ alg: alg as EmaSupportedAlg, kid, typ: header.typ });
}

// ─── Registrations ────────────────────────────────────────────────────────────

/** Structural check of a registration returned by the deployer's resolver. */
export function isWellFormedWagRegistration(registration: unknown): registration is WagRegistration {
  if (typeof registration !== 'object' || registration === null) return false;
  const r = registration as Partial<WagRegistration>;
  if (!isHttpsUrl(r.issuer)) return false;
  if (r.tenant !== undefined) {
    if (typeof r.tenant !== 'object' || r.tenant === null) return false;
    if (typeof r.tenant.claim !== 'string' || r.tenant.claim.length === 0) return false;
    if (typeof r.tenant.value !== 'string' || r.tenant.value.length === 0) return false;
  }
  if (r.jwks !== undefined) {
    if (typeof r.jwks !== 'object' || r.jwks === null || !Array.isArray(r.jwks.keys)) return false;
  }
  if (r.jwksUri !== undefined && !isHttpsUrl(r.jwksUri)) return false;
  if (r.algorithms !== undefined) {
    if (!Array.isArray(r.algorithms) || r.algorithms.length === 0) return false;
    if (!r.algorithms.every((alg) => EMA_SUPPORTED_JWT_ALGORITHMS.has(alg))) return false;
  }
  if (r.typ !== undefined) {
    if (!Array.isArray(r.typ) || r.typ.length === 0) return false;
    if (!r.typ.every((typ) => typeof typ === 'string' && typ.length > 0)) return false;
  }
  return true;
}

/**
 * Pick the one registration a grant matches (draft §6.1).
 *
 * A registration matches when its `issuer` equals `iss` and, if it names a tenant claim, the
 * grant carries that claim with the registered value. The claims are not yet verified here; the
 * match only chooses which keys to verify with, and claim validation re-checks the tenant after
 * the signature. No match is `issuer_not_trusted`; more than one fails closed, because the draft
 * requires that "an assertion can match at most one" registration.
 *
 * Only the registrations a grant matches are checked for shape, so one malformed registration
 * (say, one tenant's under a shared issuer) refuses only the grants it would have matched.
 */
export function matchWagRegistration(input: {
  iss: string;
  rawClaims: Record<string, unknown>;
  registrations: readonly unknown[];
  alg: EmaSupportedAlg;
}): Result<WagRegistration, WagValidationError> {
  const { iss, rawClaims, registrations, alg } = input;

  const matches = registrations.filter((candidate) => {
    if (typeof candidate !== 'object' || candidate === null) return false;
    const { issuer, tenant } = candidate as Partial<WagRegistration>;
    if (issuer !== iss) return false;
    if (tenant === undefined) return true;
    // A malformed tenant still counts as a match when it could be one, so it fails closed below.
    return typeof tenant !== 'object' || tenant === null || rawClaims[String(tenant.claim)] === tenant.value;
  });

  if (matches.length === 0) return err({ reason: 'issuer_not_trusted', iss });
  if (!matches.every(isWellFormedWagRegistration)) return err({ reason: 'invalid_registration', iss });
  if (matches.length > 1) return err({ reason: 'ambiguous_registration', iss, count: matches.length });

  const registration = matches[0];
  const algorithms: readonly string[] = registration.algorithms ?? WAG_DEFAULT_JWT_ALGORITHMS;
  if (!algorithms.includes(alg)) return err({ reason: 'invalid_alg', got: alg });

  return ok(registration);
}

// ─── Claims ───────────────────────────────────────────────────────────────────

interface ValidateWagClaimsInput {
  rawClaims: Record<string, unknown>;
  registration: WagRegistration;
  /** Audiences this server accepts: its issuer identifier and its token endpoint URL (draft §5.1). */
  expectedAudiences: readonly string[];
  now: number;
  clockSkewSeconds: number;
  maxAssertionLifetimeSeconds: number;
}

/**
 * Validate a WAG's claims (draft §5.1, §6.1) after its signature has been verified.
 *
 * Enforces, in order:
 *   - `iss` equals the matched registration's issuer, and its tenant claim (if any) still matches
 *   - `sub`, `jti` are non-empty strings; `exp`, `iat` are NumericDates (RFC 7519 allows fractions)
 *   - `aud` is one accepted audience, as a string or a one-element array
 *   - `cnf` and `authorization_details` fail closed (no proof-of-possession support yet)
 *   - `exp` is in the future, `iat` and `nbf` are not, all within `clockSkewSeconds`
 *   - `exp - iat` is within `maxAssertionLifetimeSeconds` (plus skew)
 *   - `scope`, if present, follows RFC 6749 §3.3
 *   - `nickname`, if a string, is truncated for display; otherwise it is dropped
 */
export function validateWagClaims(input: ValidateWagClaimsInput): Result<ValidatedWag, WagValidationError> {
  const { rawClaims, registration, expectedAudiences, now, clockSkewSeconds, maxAssertionLifetimeSeconds } = input;

  const iss = readRequiredString(rawClaims, 'iss');
  if (!iss.ok) return iss;
  if (iss.value !== registration.issuer) return err({ reason: 'issuer_not_trusted', iss: iss.value });
  if (registration.tenant && rawClaims[registration.tenant.claim] !== registration.tenant.value) {
    return err({ reason: 'issuer_not_trusted', iss: iss.value });
  }

  const sub = readRequiredString(rawClaims, 'sub');
  if (!sub.ok) return sub;

  const jti = readRequiredString(rawClaims, 'jti');
  if (!jti.ok) return jti;

  const exp = readNumericDate(rawClaims, 'exp');
  if (!exp.ok) return exp;

  const iat = readNumericDate(rawClaims, 'iat');
  if (!iat.ok) return iat;

  const aud = readAudience(rawClaims);
  if (!aud.ok) return aud;
  const audience = Array.isArray(aud.value) ? aud.value[0] : aud.value;
  if (!expectedAudiences.includes(audience)) {
    return err({ reason: 'aud_mismatch', expected: expectedAudiences[0], got: aud.value });
  }

  for (const claim of ['authorization_details', 'cnf'] as const) {
    if (rawClaims[claim] !== undefined) return err({ reason: 'unsupported_claim', claim });
  }

  // RFC 7523 §3: skew applies to `exp` too, so sub-second drift does not reject a grant at expiry.
  if (exp.value + clockSkewSeconds <= now) return err({ reason: 'expired', exp: exp.value, now });
  if (iat.value > now + clockSkewSeconds) {
    return err({ reason: 'iat_in_future', iat: iat.value, now, skew: clockSkewSeconds });
  }

  let nbf: number | undefined;
  if (rawClaims.nbf !== undefined) {
    const parsed = readNumericDate(rawClaims, 'nbf');
    if (!parsed.ok) return parsed;
    if (parsed.value > now + clockSkewSeconds) {
      return err({ reason: 'nbf_in_future', nbf: parsed.value, now, skew: clockSkewSeconds });
    }
    nbf = parsed.value;
  }

  const lifetime = exp.value - iat.value;
  if (lifetime > maxAssertionLifetimeSeconds + clockSkewSeconds) {
    return err({ reason: 'lifetime_too_long', lifetime, max: maxAssertionLifetimeSeconds });
  }

  let scope: string | undefined;
  let assertionScopes: string[] = [];
  if (rawClaims.scope !== undefined) {
    const parsed = readRequiredString(rawClaims, 'scope');
    if (!parsed.ok) return parsed;
    const tokens = parsed.value.split(' ').filter(Boolean);
    if (!tokens.every(isValidOAuthScopeToken)) return err({ reason: 'invalid_claim', claim: 'scope' });
    scope = parsed.value;
    assertionScopes = tokens;
  }

  // Display only (draft §5.1, §10): never an input to authorization or identification.
  const nickname =
    typeof rawClaims.nickname === 'string' && rawClaims.nickname.length > 0
      ? rawClaims.nickname.slice(0, WAG_NICKNAME_MAX_LENGTH)
      : undefined;

  const passThrough: Record<string, unknown> = { ...rawClaims };
  delete passThrough.nickname;
  const claims: WagClaims = {
    ...passThrough,
    iss: iss.value,
    sub: sub.value,
    aud: aud.value,
    exp: exp.value,
    iat: iat.value,
    jti: jti.value,
    ...(nbf !== undefined ? { nbf } : {}),
    ...(scope !== undefined ? { scope } : {}),
    ...(nickname !== undefined ? { nickname } : {}),
  };

  return ok({ claims, assertionScopes });
}

// ─── Mapper result ────────────────────────────────────────────────────────────

/** Validate the value returned by `mapClaims`. `null` is a refusal. */
export function validateWagMapperResult(result: unknown): Result<WagClaimsMapperResult, WagValidationError> {
  if (result === null) return err({ reason: 'mapper_denied' });
  if (typeof result !== 'object') return err({ reason: 'invalid_mapped_props' });

  const r = result as Partial<WagClaimsMapperResult>;
  if (!Array.isArray(r.scope) || !r.scope.every((s) => typeof s === 'string' && isValidOAuthScopeToken(s))) {
    return err({ reason: 'invalid_mapped_scope' });
  }
  if (!('props' in r) || r.props === undefined) return err({ reason: 'invalid_mapped_props' });
  if (r.accessTokenTTL !== undefined && (!Number.isInteger(r.accessTokenTTL) || r.accessTokenTTL <= 0)) {
    return err({ reason: 'invalid_mapped_ttl' });
  }

  return ok({ scope: r.scope, props: r.props, metadata: r.metadata, accessTokenTTL: r.accessTokenTTL });
}

// ─── Access token lifetime ────────────────────────────────────────────────────

/**
 * Cut an access token's lifetime so the token ends no more than five minutes after its grant does
 * (`WAG_MAX_ACCESS_TOKEN_OUTLIVES_GRANT_SECONDS`). The draft: the server SHOULD NOT issue access
 * tokens that outlive the assertion by a significant period (RFC 7521 §4.1). A configured or
 * mapped lifetime is the deployer's wish; this is the ceiling on it.
 *
 * Never below `minTtlSeconds`, the shortest lifetime storage can hold: a grant accepted within the
 * clock skew after its `exp` has no life left to add to. Whole seconds, rounded down, since a
 * grant's `exp` may carry a fraction and storage takes none.
 */
export function capWagAccessTokenTTL(input: {
  ttl: number;
  assertionExp: number;
  now: number;
  minTtlSeconds: number;
}): number {
  const longest = Math.floor(input.assertionExp - input.now + WAG_MAX_ACCESS_TOKEN_OUTLIVES_GRANT_SECONDS);
  return Math.max(input.minTtlSeconds, Math.min(input.ttl, longest));
}

// ─── Agent identity ───────────────────────────────────────────────────────────

/**
 * Build the identity to authorize. The draft keys an agent on its Workload Identity Provider and
 * `sub` (§5.1), and a shared issuer's tenant is part of which provider that is. The user ID is a
 * hash because subjects may contain `:`, which this library's token format reserves.
 */
export async function deriveWagAgent(claims: WagClaims, registration: WagRegistration): Promise<WagAgent> {
  const tenant = registration.tenant?.value;
  const input = JSON.stringify([claims.iss, registration.tenant?.claim ?? null, tenant ?? null, claims.sub]);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input)));
  const userId = WAG_USER_ID_PREFIX + bytesToBase64Url(digest);
  return { issuer: claims.iss, ...(tenant !== undefined ? { tenant } : {}), subject: claims.sub, userId };
}

/** The replay namespace for a grant: `jti` is meaningful only within its registration (draft §6.1). */
export function wagReplayScope(registration: WagRegistration): string {
  return registration.tenant
    ? `${registration.issuer}\n${registration.tenant.claim}=${registration.tenant.value}`
    : registration.issuer;
}

// ─── Local helpers ────────────────────────────────────────────────────────────

function isHttpsUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

function readRequiredString(claims: Record<string, unknown>, claim: string): Result<string, WagValidationError> {
  const value = claims[claim];
  if (typeof value !== 'string' || value.length === 0) return err({ reason: 'invalid_claim', claim });
  return ok(value);
}

function readNumericDate(claims: Record<string, unknown>, claim: string): Result<number, WagValidationError> {
  const value = claims[claim];
  // A NumericDate is seconds since the epoch and may carry a fraction (RFC 7519 §2).
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return err({ reason: 'invalid_claim', claim });
  return ok(value);
}

function readAudience(claims: Record<string, unknown>): Result<string | string[], WagValidationError> {
  const aud = claims.aud;
  if (typeof aud === 'string' && aud.length > 0) return ok(aud);
  if (Array.isArray(aud) && aud.length === 1 && typeof aud[0] === 'string' && aud[0].length > 0) return ok(aud);
  return err({ reason: 'invalid_claim', claim: 'aud' });
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

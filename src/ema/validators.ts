/**
 * Pure validators for the MCP Enterprise-Managed Authorization flow.
 *
 * Each function takes plain data, performs one well-defined check, and
 * returns `Result<T, EmaValidationError>`. No `this`. No I/O. No clock —
 * `now` is always passed in so tests stay deterministic.
 *
 * Composed by `OAuthProviderImpl.runEmaPipeline` in `src/oauth-provider.ts`
 * into the full token-request pipeline.
 */

import type { ClientInfo } from '../oauth-provider';
import { isValidOAuthScopeToken } from '../oauth-capabilities';
import { resourceMatches, validateResourceUri } from '../oauth-resource';
import { EMA_DEFAULT_JWT_ALGORITHM, EMA_SUPPORTED_JWT_ALGORITHMS, type EmaSupportedAlg } from './constants';
import { err, ok, type EmaValidationError, type Result } from './result';
import type {
  EmaClaimsMapperResult,
  EmaIdJagClaims,
  EmaTrustedIssuer,
  EmaTrustedIssuerResolver,
  ValidatedIdJag,
  ValidatedIdJagHeader,
} from './types';

// ─── Header ───────────────────────────────────────────────────────────────────

/**
 * Validate the JOSE header of an ID-JAG. Enforces the `typ=oauth-id-jag+jwt`
 * marker (RFC 8725 §3.11) and an `alg` within the AS's global allowlist.
 * Per-issuer `algorithms` is checked separately in `resolveTrustedIssuer`.
 *
 * `typ` is a media type, so it is compared case-insensitively and may carry the
 * `application/` prefix that RFC 7515 §4.1.9 recommends omitting.
 */
export function validateIdJagHeader(
  header: Record<string, unknown>,
  expectedTyp: string,
  supportedAlgs: ReadonlySet<EmaSupportedAlg>
): Result<ValidatedIdJagHeader, EmaValidationError> {
  // No JOSE extension is implemented, so none may be marked critical, and RFC 7797 unencoded
  // payloads would change what the signature covers.
  if (header.crit !== undefined || header.b64 !== undefined) {
    return err({ reason: 'assertion_malformed' });
  }

  const typ = header.typ;
  const normalizedTyp = typeof typ === 'string' ? typ.toLowerCase() : undefined;
  const expected = expectedTyp.toLowerCase();
  if (normalizedTyp !== expected && normalizedTyp !== `application/${expected}`) {
    return err({ reason: 'invalid_typ', got: typ });
  }

  const alg = header.alg;
  if (typeof alg !== 'string' || alg === 'none' || !supportedAlgs.has(alg as EmaSupportedAlg)) {
    return err({ reason: 'invalid_alg', got: alg });
  }

  const kid = header.kid;
  if (kid !== undefined && (typeof kid !== 'string' || kid.length === 0)) {
    return err({ reason: 'assertion_malformed' });
  }

  return ok({ typ: typ as string, alg, kid });
}

// ─── Issuer trust ─────────────────────────────────────────────────────────────

interface ResolveTrustedIssuerInput<Env> {
  iss: unknown;
  alg: EmaSupportedAlg;
  resolver: EmaTrustedIssuerResolver<Env>;
  env: Env;
  request: Request;
  clientInfo: ClientInfo;
}

/**
 * Resolve the `iss` claim through the deployer-supplied resolver, then
 * validate the returned configuration before signature verification ever
 * runs against it.
 *
 * Every trust failure here collapses to `issuer_not_trusted` so an attacker
 * cannot distinguish "unknown IdP" from "resolver returned a malformed
 * config". An `alg` outside the issuer's allowlist is reported as
 * `invalid_alg` so the deployer can see it in `onError`; both reach the
 * client as the same generic `invalid_grant` "Invalid assertion".
 *
 * The resolver's returned `issuer` field MUST equal the input `iss`.
 * Otherwise a buggy resolver could be tricked into returning a config
 * for IdP B while validating a JWT that claims to be from IdP A,
 * which would let an attacker forge any IdP they like (since the JWKS
 * would be fetched from B's URI).
 */
export async function resolveTrustedIssuer<Env>(
  input: ResolveTrustedIssuerInput<Env>
): Promise<Result<EmaTrustedIssuer, EmaValidationError>> {
  const { iss, alg, resolver, env, request, clientInfo } = input;

  if (typeof iss !== 'string' || iss.length === 0) {
    return err({ reason: 'invalid_claim', claim: 'iss' });
  }

  let resolved: EmaTrustedIssuer | null;
  try {
    resolved = await resolver({ iss, env, request, clientInfo });
  } catch {
    return err({ reason: 'issuer_not_trusted', iss });
  }

  if (!resolved) {
    return err({ reason: 'issuer_not_trusted', iss });
  }

  // The resolver's returned `issuer` must match the input — this prevents
  // a confused-deputy attack where the resolver is coaxed into returning
  // a different IdP's config than the one the assertion claims.
  if (resolved.issuer !== iss) {
    return err({ reason: 'issuer_not_trusted', iss });
  }

  if (!isWellFormedTrustedIssuer(resolved)) {
    return err({ reason: 'issuer_not_trusted', iss });
  }

  const allowedAlgorithms = resolved.algorithms ?? [EMA_DEFAULT_JWT_ALGORITHM];
  if (!allowedAlgorithms.includes(alg)) {
    return err({ reason: 'invalid_alg', got: alg });
  }

  return ok(resolved);
}

/**
 * Per-request structural validation of an `EmaTrustedIssuer` returned by
 * a dynamic resolver. Mirrors the construction-time checks that the
 * static-array shape used to get for free.
 */
function isWellFormedTrustedIssuer(issuer: EmaTrustedIssuer): boolean {
  // RFC 8414 §2 requires the issuer identifier to be an HTTPS URL.
  let issuerUrl: URL;
  try {
    issuerUrl = new URL(issuer.issuer);
  } catch {
    return false;
  }
  if (issuerUrl.protocol !== 'https:') return false;

  let jwksUrl: URL;
  try {
    jwksUrl = new URL(issuer.jwksUri);
  } catch {
    return false;
  }
  if (jwksUrl.protocol !== 'https:') return false;

  const algorithms = issuer.algorithms ?? [EMA_DEFAULT_JWT_ALGORITHM];
  if (algorithms.length === 0) return false;
  for (const alg of algorithms) {
    if (!EMA_SUPPORTED_JWT_ALGORITHMS.has(alg as EmaSupportedAlg)) return false;
  }

  if (issuer.audience !== undefined) {
    try {
      new URL(issuer.audience);
    } catch {
      return false;
    }
  }

  return true;
}

// ─── Claims ───────────────────────────────────────────────────────────────────

interface ValidateClaimsInput {
  rawClaims: Record<string, unknown>;
  trustedIssuer: EmaTrustedIssuer;
  expectedAudience: string;
  clientId: string;
  /**
   * The configured resource the token will be bound to, or a resolver called after the
   * assertion's own claims (audience, client, time window, scope, resource URI syntax)
   * have all passed.
   */
  configuredResource: string | ((claimResources: string[] | undefined) => string);
  now: number;
  clockSkewSeconds: number;
  maxAssertionLifetimeSeconds: number;
}

/**
 * Validate the ID-JAG claims and produce a typed `ValidatedIdJag`.
 *
 * Enforces (in order):
 *   - presence + type of `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, `iat`
 *   - `aud` is the AS's expected audience, as a string or single-element array
 *   - `iss` is not the expected audience (ID-JAG §9.3: never redeem a self-issued ID-JAG)
 *   - unsupported authorization-bearing claims fail closed
 *   - `client_id` matches the authenticated client
 *   - `exp` is in the future
 *   - `iat` is not more than `clockSkewSeconds` in the future
 *   - `nbf` (if present) is ≤ `now + clockSkewSeconds`
 *   - `exp - iat` does not exceed `maxAssertionLifetimeSeconds + clockSkewSeconds`
 *   - `scope` (if present) conforms to RFC 6749 §3.3 grammar
 *   - optional `resource` is a valid RFC 8707 URI, or an array of them, one of which matches
 *     the resource the token is for
 *   - the configured resource is used when `resource` is omitted
 *   - optional `tenant`, `aud_tenant`, `aud_sub`, `acr`, `amr`, `auth_time`, `sub_id` with
 *     another type than `EmaIdJagClaims` declares are dropped and listed in `ignoredClaims`
 */
export function validateIdJagClaims(input: ValidateClaimsInput): Result<ValidatedIdJag, EmaValidationError> {
  const { rawClaims, trustedIssuer, expectedAudience, clientId, configuredResource } = input;
  const { now, clockSkewSeconds, maxAssertionLifetimeSeconds } = input;

  const iss = readRequiredString(rawClaims, 'iss');
  if (!iss.ok) return iss;

  // Defense-in-depth: trustedIssuer.issuer must equal claims.iss because that's
  // how `resolveTrustedIssuer` picked it. Reassert here so the function is
  // self-contained and the type narrows.
  if (iss.value !== trustedIssuer.issuer) {
    return err({ reason: 'issuer_not_trusted', iss: iss.value });
  }

  const sub = readRequiredString(rawClaims, 'sub');
  if (!sub.ok) return sub;

  const aud = readAudienceClaim(rawClaims);
  if (!aud.ok) return aud;

  for (const claim of ['authorization_details', 'cnf'] as const) {
    if (rawClaims[claim] !== undefined) return err({ reason: 'unsupported_claim', claim });
  }

  // The MCP EMA profile follows the core ID-JAG specification in making
  // `resource` optional. Keep tokens pinned to this provider's declared
  // resource when the IdP omits the claim; a present claim is still validated.
  const claimResources = readIdJagResourceClaim(rawClaims);
  if (!claimResources.ok) return claimResources;

  const claimClientId = readRequiredString(rawClaims, 'client_id');
  if (!claimClientId.ok) return claimClientId;

  const jti = readRequiredString(rawClaims, 'jti');
  if (!jti.ok) return jti;

  const exp = readNumericDateClaim(rawClaims, 'exp');
  if (!exp.ok) return exp;

  const iat = readNumericDateClaim(rawClaims, 'iat');
  if (!iat.ok) return iat;

  const audience = Array.isArray(aud.value) ? aud.value[0] : aud.value;
  if (audience !== expectedAudience) {
    return err({ reason: 'aud_mismatch', expected: expectedAudience, got: aud.value });
  }

  // ID-JAG §9.3: an ID-JAG must cross a trust domain, so this server never redeems one it
  // issued. A resolver that trusts this server's own issuer would otherwise allow it.
  if (iss.value === expectedAudience) {
    return err({ reason: 'self_issued', iss: iss.value });
  }

  if (claimClientId.value !== clientId) {
    return err({ reason: 'client_id_mismatch', expected: clientId, got: claimClientId.value });
  }

  // RFC 7523 §3 rule 4: skew applies to `exp` too, otherwise sub-second
  // clock drift between IdP and AS rejects assertions right at expiry.
  if (exp.value + clockSkewSeconds <= now) {
    return err({ reason: 'expired', exp: exp.value, now });
  }

  if (iat.value > now + clockSkewSeconds) {
    return err({ reason: 'iat_in_future', iat: iat.value, now, skew: clockSkewSeconds });
  }

  // Optional `nbf` (not-before) claim, RFC 7519 §4.1.5 / RFC 7523 §3 rule 5.
  if (rawClaims.nbf !== undefined) {
    const nbf = readNumericDateClaim(rawClaims, 'nbf');
    if (!nbf.ok) return nbf;
    if (nbf.value > now + clockSkewSeconds) {
      return err({ reason: 'nbf_in_future', nbf: nbf.value, now, skew: clockSkewSeconds });
    }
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
    for (const token of tokens) {
      if (!isValidOAuthScopeToken(token)) return err({ reason: 'invalid_claim', claim: 'scope' });
    }
    scope = parsed.value;
    assertionScopes = tokens;
  }

  // Resource checks run after the assertion's own validity checks so an expired or
  // wrong-audience assertion fails `invalid_grant` rather than `invalid_target`.
  if (claimResources.value !== undefined) {
    const invalid = claimResources.value.find((entry) => !validateResourceUri(entry));
    if (invalid !== undefined) return err({ reason: 'resource_invalid', resource: invalid });
  }

  const targetResource =
    typeof configuredResource === 'function' ? configuredResource(claimResources.value) : configuredResource;

  let resource = targetResource;
  if (claimResources.value !== undefined) {
    const matched = claimResources.value.find((entry) => resourceMatches(entry, targetResource));
    if (matched === undefined) {
      const got = claimResources.value.length === 1 ? claimResources.value[0] : claimResources.value;
      return err({ reason: 'resource_mismatch', expected: targetResource, got });
    }
    resource = matched;
  }

  // A malformed optional claim was never checked before it was typed, so it doesn't fail the
  // assertion. It is dropped, so `mapClaims` can trust the declared types, and reported.
  const ignoredClaims = findMalformedIdentityClaims(rawClaims);
  const passedThrough = { ...rawClaims };
  for (const claim of ignoredClaims) delete passedThrough[claim];

  const claims: EmaIdJagClaims = {
    ...passedThrough,
    iss: iss.value,
    sub: sub.value,
    aud: aud.value,
    resource,
    client_id: claimClientId.value,
    jti: jti.value,
    exp: exp.value,
    iat: iat.value,
    scope,
  };

  return ok({ claims, resource, configuredResource: targetResource, assertionScopes, ignoredClaims });
}

/**
 * Read the optional ID-JAG `resource` claim: one resource URI, or a non-empty array of them
 * (ID-JAG §3.1). `undefined` when the claim is absent. Only the shape is checked here;
 * `validateIdJagClaims` checks each entry is an RFC 8707 URI.
 */
function readIdJagResourceClaim(claims: Record<string, unknown>): Result<string[] | undefined, EmaValidationError> {
  const value = claims.resource;
  if (value === undefined) return ok(undefined);
  const entries = typeof value === 'string' ? [value] : value;
  if (!Array.isArray(entries) || entries.length === 0) {
    return err({ reason: 'invalid_claim', claim: 'resource' });
  }
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry.length === 0) {
      return err({ reason: 'invalid_claim', claim: 'resource' });
    }
  }
  return ok(entries as string[]);
}

/**
 * The optional identity claims typed on `EmaIdJagClaims` that are present with another type,
 * such as an `amr` string instead of an array.
 */
function findMalformedIdentityClaims(claims: Record<string, unknown>): string[] {
  const malformed: string[] = [];
  for (const claim of ['tenant', 'aud_tenant', 'aud_sub', 'acr'] as const) {
    const value = claims[claim];
    if (value !== undefined && (typeof value !== 'string' || value.length === 0)) malformed.push(claim);
  }

  const amr = claims.amr;
  if (amr !== undefined && !(Array.isArray(amr) && amr.every((method) => typeof method === 'string'))) {
    malformed.push('amr');
  }

  if (claims.auth_time !== undefined && !readNumericDateClaim(claims, 'auth_time').ok) {
    malformed.push('auth_time');
  }

  // RFC 9493 §3: a subject identifier is a JSON object with a string `format` member.
  const subId = claims.sub_id;
  if (
    subId !== undefined &&
    (typeof subId !== 'object' ||
      subId === null ||
      Array.isArray(subId) ||
      typeof (subId as { format?: unknown }).format !== 'string')
  ) {
    malformed.push('sub_id');
  }

  return malformed;
}

// ─── Scope parameter parsing ──────────────────────────────────────────────────

/**
 * Parse the `scope` parameter of the token request and downscope it to the
 * assertion's own scope claim. If the request omits `scope`, the assertion's
 * scopes are used directly.
 */
export function parseEmaScopeParam(
  scope: unknown,
  assertionScopes: readonly string[]
): Result<string[], EmaValidationError> {
  let requested: string[];
  if (scope === undefined) {
    requested = [...assertionScopes];
  } else if (typeof scope === 'string') {
    const tokens = scope.split(' ').filter(Boolean);
    for (const token of tokens) {
      if (!isValidOAuthScopeToken(token)) return err({ reason: 'invalid_scope_param' });
    }
    requested = tokens;
  } else if (Array.isArray(scope) && scope.every((value) => typeof value === 'string')) {
    requested = [];
    for (const part of scope as string[]) {
      const tokens = part.split(' ').filter(Boolean);
      for (const token of tokens) {
        if (!isValidOAuthScopeToken(token)) return err({ reason: 'invalid_scope_param' });
      }
      requested.push(...tokens);
    }
  } else {
    return err({ reason: 'invalid_scope_param' });
  }

  if (assertionScopes.length > 0) {
    const allowed = new Set(assertionScopes);
    requested = requested.filter((token) => allowed.has(token));
  }

  return ok(requested);
}

// ─── Mapper result ────────────────────────────────────────────────────────────

/**
 * Validate the shape of the value returned by the deployer's `mapClaims`
 * callback. A `null` return is treated as a deny decision.
 *
 * The `userId.includes(':')` rejection mirrors the opaque token format
 * (`userId:grantId:secret`) used elsewhere in this provider.
 */
export function validateEmaMapperResult(result: unknown): Result<EmaClaimsMapperResult, EmaValidationError> {
  if (result === null) {
    return err({ reason: 'mapper_denied' });
  }

  if (typeof result !== 'object') {
    return err({ reason: 'invalid_mapped_user' });
  }

  const r = result as Partial<EmaClaimsMapperResult>;

  if (typeof r.userId !== 'string' || r.userId.length === 0 || r.userId.includes(':')) {
    return err({ reason: 'invalid_mapped_user' });
  }

  if (!Array.isArray(r.scope) || !r.scope.every((s) => typeof s === 'string' && isValidOAuthScopeToken(s))) {
    return err({ reason: 'invalid_mapped_scope' });
  }

  if (!('props' in r) || r.props === undefined) {
    return err({ reason: 'invalid_mapped_props' });
  }

  if (r.accessTokenTTL !== undefined) {
    if (typeof r.accessTokenTTL !== 'number' || !Number.isFinite(r.accessTokenTTL) || r.accessTokenTTL <= 0) {
      return err({ reason: 'invalid_mapped_ttl' });
    }
  }

  return ok({
    userId: r.userId,
    scope: r.scope,
    props: r.props,
    metadata: r.metadata,
    accessTokenTTL: r.accessTokenTTL,
  });
}

// ─── Access token TTL ─────────────────────────────────────────────────────────

interface ComputeTtlInput {
  configuredDefaultSeconds: number;
  assertionExp: number;
  mapperTtl: number | undefined;
  now: number;
  /** The clock skew `validateIdJagClaims` allowed past `exp`, so both checks agree. */
  clockSkewSeconds: number;
  /**
   * Minimum storable token lifetime. Cloudflare KV rejects token writes whose
   * expiration is less than 60 seconds away, so a resolved TTL below this would
   * make the mint fail with an opaque KV 400. The caller passes the shared
   * `KV_MIN_EXPIRATION_TTL_SECONDS` constant.
   */
  minTtlSeconds: number;
}

/**
 * Compute the access token TTL: mapper override wins, otherwise the AS
 * default. The assertion's `exp` is the lifetime of the grant, not of the
 * issued token (RFC 7523 §3); we only re-check it here to catch the
 * TOCTOU window between claim validation and token mint.
 */
export function computeEmaAccessTokenTTL(input: ComputeTtlInput): Result<number, EmaValidationError> {
  const { configuredDefaultSeconds, assertionExp, mapperTtl, now, clockSkewSeconds, minTtlSeconds } = input;

  if (assertionExp + clockSkewSeconds <= now) {
    return err({ reason: 'assertion_expired_after_processing' });
  }

  const ttl = mapperTtl ?? configuredDefaultSeconds;

  // A mapper-supplied TTL below KV's minimum would produce an unstorable token.
  // (The configured default is validated to be storable at OAuthProvider construction.)
  if (ttl < minTtlSeconds) {
    return err({ reason: 'invalid_mapped_ttl' });
  }

  return ok(ttl);
}

// ─── Local helpers (not exported) ─────────────────────────────────────────────

function readRequiredString(claims: Record<string, unknown>, claimName: string): Result<string, EmaValidationError> {
  const value = claims[claimName];
  if (typeof value !== 'string' || value.length === 0) {
    return err({ reason: 'invalid_claim', claim: claimName });
  }
  return ok(value);
}

function readAudienceClaim(claims: Record<string, unknown>): Result<string | string[], EmaValidationError> {
  const aud = claims.aud;
  if (typeof aud === 'string' && aud.length > 0) {
    return ok(aud);
  }
  if (Array.isArray(aud) && aud.length === 1 && typeof aud[0] === 'string' && aud[0].length > 0) {
    return ok(aud);
  }
  return err({ reason: 'invalid_claim', claim: 'aud' });
}

function readNumericDateClaim(claims: Record<string, unknown>, claimName: string): Result<number, EmaValidationError> {
  const value = claims[claimName];
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    return err({ reason: 'invalid_claim', claim: claimName });
  }
  return ok(value);
}

/**
 * Signing keys for WAG registrations (draft §6.2).
 *
 * A registration's keys come from one of three places, in this order: a JWK Set given
 * inline, a JWKS URL, or the `jwks_uri` of the issuer's OpenID Connect discovery document.
 * Keys are never taken from the grant. Fetched key sets reuse the ID-JAG JWKS provider
 * (size cap, timeout, cache, rate-limited refresh on an unknown `kid`); discovery documents
 * are fetched without following redirects, so they come from the issuer's own host, and
 * must name the registration's issuer exactly.
 */

import { OUTBOUND_USER_AGENT, isRedirectResponse } from '../oauth-http';
import { createDefaultJwksProvider, readJsonWithSizeLimit } from '../ema/jwks';
import { err, ok, type Result } from '../ema/result';
import type { JsonWebKeySet } from '../ema/types';
import { EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS, EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS } from '../ema/constants';
import {
  WAG_DISCOVERY_FETCH_TIMEOUT_MS,
  WAG_DISCOVERY_MAX_SIZE_BYTES,
  WAG_DISCOVERY_PATH,
  WAG_KEY_CACHE_MAX_ENTRIES,
} from './constants';
import type { WagValidationError } from './result';
import type { WagRegistration } from './types';

/** Resolves a registration's current signing keys. */
export interface WagKeyResolver {
  resolve(
    registration: WagRegistration,
    opts: { forceRefresh: boolean; now: number }
  ): Promise<Result<JsonWebKeySet, WagValidationError>>;
}

/** Create a key resolver with its own caches, one per provider instance. */
export function createWagKeyResolver(opts: { cacheTtlSeconds?: number } = {}): WagKeyResolver {
  const cacheTtl = opts.cacheTtlSeconds ?? EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS;
  // Every cache is bounded: a registration's issuer is the grant's unverified `iss`, so a resolver
  // that trusts issuers by pattern would otherwise let requests grow them without limit.
  const jwksProvider = createDefaultJwksProvider({ cacheTtlSeconds: cacheTtl, maxEntries: WAG_KEY_CACHE_MAX_ENTRIES });
  const discovered = new Map<string, { jwksUri: string; expiresAt: number }>();
  // After a failure, wait before asking the issuer again, so requests cannot drive a fetch each.
  const failedUntil = new Map<string, number>();

  async function discoverJwksUri(issuer: string, now: number): Promise<Result<string, WagValidationError>> {
    const cached = discovered.get(issuer);
    if (cached && cached.expiresAt > now) return ok(cached.jwksUri);
    if ((failedUntil.get(issuer) ?? 0) > now) return err({ reason: 'discovery_failed', issuer });
    const result = await fetchJwksUri(issuer, now);
    if (result.ok) failedUntil.delete(issuer);
    else remember(failedUntil, issuer, now + EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS);
    return result;
  }

  async function fetchJwksUri(issuer: string, now: number): Promise<Result<string, WagValidationError>> {
    const url = issuer.replace(/\/+$/, '') + WAG_DISCOVERY_PATH;
    const abortController = new AbortController();
    const timeoutId = setTimeout(() => abortController.abort(), WAG_DISCOVERY_FETCH_TIMEOUT_MS);
    try {
      const response = await fetch(url, {
        headers: { Accept: 'application/json', 'User-Agent': OUTBOUND_USER_AGENT },
        signal: abortController.signal,
        redirect: 'manual',
      } as RequestInit);
      if (isRedirectResponse(response) || !response.ok) {
        await response.body?.cancel().catch(() => undefined);
        return err({ reason: 'discovery_failed', issuer, status: response.status });
      }
      const contentLength = response.headers.get('content-length');
      if (contentLength && parseInt(contentLength, 10) > WAG_DISCOVERY_MAX_SIZE_BYTES) {
        await response.body?.cancel().catch(() => undefined);
        return err({ reason: 'discovery_failed', issuer, status: response.status });
      }
      const metadata = await readJsonWithSizeLimit(response, WAG_DISCOVERY_MAX_SIZE_BYTES);
      if (!metadata.ok) return err({ reason: 'discovery_failed', issuer });

      // The document must describe this issuer (OIDC Discovery §4.3), and name an https key set.
      const { issuer: documentIssuer, jwks_uri: jwksUri } = metadata.value;
      if (documentIssuer !== issuer || typeof jwksUri !== 'string' || !isHttpsUrl(jwksUri)) {
        return err({ reason: 'discovery_invalid', issuer });
      }

      remember(discovered, issuer, { jwksUri, expiresAt: now + cacheTtl });
      return ok(jwksUri);
    } catch {
      return err({ reason: 'discovery_failed', issuer });
    } finally {
      clearTimeout(timeoutId);
    }
  }

  return {
    async resolve(registration, { forceRefresh, now }) {
      if (registration.jwks) return ok(registration.jwks);

      let jwksUri = registration.jwksUri;
      if (jwksUri === undefined) {
        const found = await discoverJwksUri(registration.issuer, now);
        if (!found.ok) return found;
        jwksUri = found.value;
      }

      // The JWKS provider caches by its `issuer` field; key the cache by URL, so two
      // registrations can never share a key set unless they name the same one.
      return await jwksProvider.fetch({ issuer: jwksUri, jwksUri }, { forceRefresh, now });
    },
  };
}

/** Set an entry, evicting the oldest past the cap. Maps iterate in insertion order. */
function remember<V>(cache: Map<string, V>, key: string, value: V): void {
  cache.delete(key);
  if (cache.size >= WAG_KEY_CACHE_MAX_ENTRIES) {
    const oldest = cache.keys().next();
    if (!oldest.done) cache.delete(oldest.value);
  }
  cache.set(key, value);
}

function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

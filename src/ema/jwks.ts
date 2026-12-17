/**
 * Default `EmaJwksProvider`: fetches IdP signing keys with caching and a
 * force-refresh cool-down. The cool-down defends against attackers that
 * spam random `kid` values to amplify load on the IdP's JWKS endpoint.
 *
 * The cache lives inside the returned provider closure, so each
 * `OAuthProvider` instance has its own cache — no cross-instance bleed.
 */

import { OUTBOUND_USER_AGENT, isRedirectResponse } from '../oauth-http';
import {
  EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS,
  EMA_JWKS_FETCH_TIMEOUT_MS,
  EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS,
  EMA_JWKS_MAX_SIZE_BYTES,
} from './constants';
import { err, ok, type EmaValidationError, type Result } from './result';
import type { EmaJwksProvider, JsonWebKeySet, OAuthJsonWebKey } from './types';

interface JwksCacheEntry {
  jwks: JsonWebKeySet;
  expiresAt: number;
  /** Earliest time at which a force-refresh against the IdP is permitted. */
  nextForceRefreshAllowedAt: number;
}

interface DefaultJwksProviderOptions {
  /** Cache TTL in seconds; defaults to `EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS`. */
  cacheTtlSeconds?: number;
  /**
   * Most JWKS kept in the cache. The oldest entry is evicted past it. Unbounded by default, which
   * suits a deployer-configured issuer list; set it when the JWKS URLs come from client metadata.
   */
  maxEntries?: number;
  /**
   * Refuse a JWKS URL that redirects instead of following it. Set when the URL comes from client
   * metadata: a redirect from a host the client doesn't control (an OAuth error redirect on this
   * server's own host) would otherwise let that host vouch for keys served by another.
   */
  refuseRedirects?: boolean;
  /** Largest JWKS response accepted; defaults to `EMA_JWKS_MAX_SIZE_BYTES`. */
  maxSizeBytes?: number;
}

/** Create the default JWKS provider — a closure with its own private cache. */
export function createDefaultJwksProvider(opts: DefaultJwksProviderOptions = {}): EmaJwksProvider {
  const cache = new Map<string, JwksCacheEntry>();
  const cacheTtl = opts.cacheTtlSeconds ?? EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS;
  const maxSizeBytes = opts.maxSizeBytes ?? EMA_JWKS_MAX_SIZE_BYTES;

  return {
    async fetch(issuer, { forceRefresh, now }) {
      // Keyed by the URL as well as the issuer: a dynamic resolver can return different
      // `jwksUri` values for one issuer (two tenant rows, say), and keys fetched from one
      // URL must never verify an assertion resolved to the other.
      const cacheKey = `${issuer.issuer}\n${issuer.jwksUri}`;
      const cached = cache.get(cacheKey);

      if (!forceRefresh && cached && cached.expiresAt > now) {
        return ok(cached.jwks);
      }

      // Anti-DoS: serve the cached JWKS rather than spam the IdP when a
      // force-refresh is requested too soon after the previous one.
      //
      // Returning stale keys is safe — signature verification still has to
      // succeed against them. If the IdP genuinely rotated, the verify step
      // will reject, the assertion path will fail with `no_matching_key` or
      // `signature_failed`, and the next force-refresh after the cooldown
      // window will pick up the new key.
      if (forceRefresh && cached && cached.nextForceRefreshAllowedAt > now) {
        return ok(cached.jwks);
      }

      const downloaded = await downloadJwks(issuer.jwksUri, {
        bypassHttpCache: forceRefresh,
        maxSizeBytes,
        refuseRedirects: opts.refuseRedirects ?? false,
      });
      if (!downloaded.ok) {
        // A failed refresh starts the cool-down too, so while the IdP's endpoint is down a stream
        // of bad assertions can't turn into a stream of requests to it.
        if (forceRefresh && cached) cached.nextForceRefreshAllowedAt = now + EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS;
        return downloaded;
      }

      const jwks = downloaded.value;
      cache.delete(cacheKey);
      if (opts.maxEntries !== undefined && cache.size >= opts.maxEntries) {
        // Maps iterate in insertion order, and a refreshed entry is re-inserted above.
        const oldest = cache.keys().next();
        if (!oldest.done) cache.delete(oldest.value);
      }
      cache.set(cacheKey, {
        jwks,
        expiresAt: now + cacheTtl,
        nextForceRefreshAllowedAt: now + EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS,
      });
      return ok(jwks);
    },
  };
}

/**
 * Fetches and size-checks a JWKS. A normal fetch lets Cloudflare's HTTP cache answer. A refresh,
 * which looks for keys the cached set lacks, must not: the cache could hand back the same old
 * set until it expires.
 */
async function downloadJwks(
  jwksUri: string,
  opts: { bypassHttpCache: boolean; maxSizeBytes: number; refuseRedirects: boolean }
): Promise<Result<JsonWebKeySet, EmaValidationError>> {
  const abortController = new AbortController();
  const timeoutId = setTimeout(() => abortController.abort(), EMA_JWKS_FETCH_TIMEOUT_MS);
  const init = {
    headers: { Accept: 'application/json', 'User-Agent': OUTBOUND_USER_AGENT },
    signal: abortController.signal,
    ...(opts.refuseRedirects ? { redirect: 'manual' } : {}),
  };

  try {
    let response: Response;
    if (opts.bypassHttpCache) {
      try {
        response = await fetch(jwksUri, { ...init, cache: 'no-store' } as RequestInit);
      } catch (error) {
        // Workers before the `cache_option_enabled` compatibility date reject the `cache` option
        // ("The 'cache' field on 'RequestInitializerDict' is not implemented."). Without
        // `cacheEverything` a JSON response isn't served from Cloudflare's cache anyway.
        if (!(error instanceof Error) || !/\bcache\b/i.test(error.message)) throw error;
        response = await fetch(jwksUri, init as RequestInit);
      }
    } else {
      response = await fetch(jwksUri, { ...init, cf: { cacheEverything: true } } as RequestInit);
    }

    if (opts.refuseRedirects && isRedirectResponse(response)) {
      await response.body?.cancel().catch(() => undefined);
      return err({ reason: 'jwks_fetch_failed', status: response.status });
    }
    if (!response.ok) {
      return err({ reason: 'jwks_fetch_failed', status: response.status });
    }

    const contentLength = response.headers.get('content-length');
    if (contentLength && parseInt(contentLength, 10) > opts.maxSizeBytes) {
      return err({ reason: 'jwks_fetch_failed', status: response.status });
    }

    const rawJwks = await readJsonWithSizeLimit(response, opts.maxSizeBytes);
    if (!rawJwks.ok) return err({ reason: 'jwks_fetch_failed' });
    if (!Array.isArray(rawJwks.value.keys)) {
      return err({ reason: 'jwks_fetch_failed' });
    }

    return ok({ keys: rawJwks.value.keys as OAuthJsonWebKey[] });
  } catch {
    return err({ reason: 'jwks_fetch_failed' });
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Streaming JSON reader that rejects responses exceeding `maxBytes`.
 * Bounds memory consumption before we attempt to JSON-parse the body.
 * Also used for WAG issuer discovery documents (`src/wag/keys.ts`).
 */
export async function readJsonWithSizeLimit(
  response: Response,
  maxBytes: number
): Promise<{ ok: true; value: Record<string, unknown> } | { ok: false }> {
  if (!response.body) return { ok: false };

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        reader.cancel();
        return { ok: false };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const parsed = JSON.parse(new TextDecoder().decode(merged));
    if (typeof parsed !== 'object' || parsed === null) {
      return { ok: false };
    }
    return { ok: true, value: parsed as Record<string, unknown> };
  } catch {
    return { ok: false };
  }
}

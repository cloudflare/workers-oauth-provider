/**
 * HTTP details shared by the authorization-server host (`OAuthProvider`, `OAuthAuthorizationServer`)
 * and the resource-server host (`OAuthResourceServer`), so the two can't drift apart.
 */

import { version } from '../package.json';

/**
 * `User-Agent` sent on the library's own outbound fetches (EMA JWKS, Client ID Metadata Documents).
 * Workers' `fetch` sends none by default, and common WAF rule sets (AWS WAF's `NoUserAgent_HEADER`,
 * for one) block requests without it, so an IdP or client behind one would answer `403`. The RFC 9110
 * product token carries the release, and the comment points an operator at who is calling.
 */
export const OUTBOUND_USER_AGENT = `workers-oauth-provider/${version} (+https://github.com/cloudflare/workers-oauth-provider)`;

/**
 * Whether a response came from anywhere but the URL that was asked for: a 3xx returned by a
 * `redirect: 'manual'` fetch, or a response the runtime reached by following a redirect anyway.
 * Fetches whose URL is an identity (Client ID Metadata Documents, a CIMD client's `jwks_uri`)
 * refuse both, so a host the client doesn't control can't vouch for content served by another.
 */
export function isRedirectResponse(response: Response): boolean {
  return response.redirected || (response.status >= 300 && response.status < 400);
}

/**
 * Adds CORS headers for a browser client. The request's `Origin` is reflected: bearer tokens are
 * not ambient credentials, so any origin may present one it holds. Browser OAuth and MCP clients
 * need `WWW-Authenticate` (discovery, step-up) and `Retry-After` (backoff) exposed. Headers the
 * response already carries are kept, so an API handler can narrow who may read its responses.
 * Preflights (`OPTIONS`) are answered by the hosts before any handler runs and stay permissive, so
 * an MCP client's preflight always succeeds; the browser enforces the handler's policy on the actual
 * response, and sending the request carries no ambient credential to abuse.
 */
export function withCorsHeaders(response: Response, request: Request): Response {
  const origin = request.headers.get('Origin');
  if (!origin) return response;
  const cors = new Response(response.body, response);
  const setUnlessPresent = (name: string, value: string) => {
    if (!cors.headers.has(name)) cors.headers.set(name, value);
  };
  setUnlessPresent('Access-Control-Allow-Origin', origin);
  setUnlessPresent('Access-Control-Allow-Methods', '*');
  // Authorization must be named: `*` doesn't cover it.
  setUnlessPresent('Access-Control-Allow-Headers', 'Authorization, *');
  setUnlessPresent('Access-Control-Max-Age', '86400');
  appendHeaderValue(cors.headers, 'Vary', 'Origin');
  appendHeaderValue(cors.headers, 'Access-Control-Expose-Headers', 'WWW-Authenticate');
  appendHeaderValue(cors.headers, 'Access-Control-Expose-Headers', 'Retry-After');
  return cors;
}

/** Adds `value` to a comma-separated header unless it's already there (case-insensitively). */
function appendHeaderValue(headers: Headers, name: string, value: string): void {
  const values = (headers.get(name) ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  if (!values.some((item) => item.toLowerCase() === value.toLowerCase())) values.push(value);
  headers.set(name, values.join(', '));
}

/**
 * A resource's required scopes: `requiredScopes`, or the deprecated `resourceMetadata.scopes_supported`
 * it replaces. Both at once is ambiguous and refused.
 */
export function resolveRequiredScopes(
  requiredScopes: readonly string[] | undefined,
  deprecatedScopesSupported: readonly string[] | undefined
): string[] | undefined {
  if (requiredScopes !== undefined && deprecatedScopesSupported !== undefined) {
    throw new TypeError('Set requiredScopes only: resourceMetadata.scopes_supported is deprecated in its favour');
  }
  const scopes = requiredScopes ?? deprecatedScopesSupported;
  return scopes === undefined ? undefined : [...scopes];
}

/**
 * The scopes a protected resource advertises and challenges with: deduplicated, and without
 * `offline_access`, which is an authorization-server capability rather than a resource requirement.
 */
export function baselineResourceScopes(scopes: readonly string[]): string[] {
  return [...new Set(scopes)].filter((scope) => scope !== 'offline_access');
}

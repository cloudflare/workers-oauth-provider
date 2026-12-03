/**
 * Constants for MCP Enterprise-Managed Authorization (EMA).
 *
 * Co-located so that anyone touching the EMA code path sees every magic
 * number in one place. Public-facing defaults can be overridden via
 * `EmaOptions`.
 */

/**
 * JWT `typ` header value required for ID-JAG assertions (RFC 8725 §3.11). Compared
 * case-insensitively, with or without the `application/` prefix (RFC 7515 §4.1.9).
 */
export const EMA_ID_JAG_JWT_TYPE = 'oauth-id-jag+jwt';

/**
 * Grant-profile URN advertised in `authorization_grant_profiles_supported`
 * when EMA is configured (MCP Enterprise-Managed Authorization spec).
 */
export const EMA_ID_JAG_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';

/** Maximum compact JWT assertion size accepted at the token endpoint. */
export const EMA_MAX_JWT_BYTES = 16 * 1024;

/**
 * Maximum JWKS response size accepted from a trusted enterprise IdP. Sized for an IdP that
 * publishes ML-DSA keys (an ML-DSA-87 public JWK is about 3.5 KB) next to its classical ones.
 */
export const EMA_JWKS_MAX_SIZE_BYTES = 128 * 1024;

/** Most trusted-issuer JWKS kept in the per-isolate cache. The oldest entry is evicted past it. */
export const EMA_JWKS_CACHE_MAX_ENTRIES = 256;

/** Request timeout for JWKS fetches. */
export const EMA_JWKS_FETCH_TIMEOUT_MS = 10_000;

/** Default JWKS cache TTL. */
export const EMA_DEFAULT_JWKS_CACHE_TTL_SECONDS = 5 * 60;

/** Default allowed clock skew for ID-JAG time claim validation. */
export const EMA_DEFAULT_CLOCK_SKEW_SECONDS = 60;

/** Default maximum accepted ID-JAG lifetime. */
export const EMA_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS = 5 * 60;

/**
 * Minimum cool-down between JWKS force-refreshes per issuer.
 * Defends against attackers that send many assertions with random `kid`
 * values to amplify load on the IdP's JWKS endpoint.
 */
export const EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS = 30;

/** Floor for the `jti` replay marker's KV TTL; KV rejects a sub-60s expiration. */
export const EMA_JTI_MIN_TTL_SECONDS = 60;

/** Default JWT signing algorithm assumed for a trusted issuer. */
export const EMA_DEFAULT_JWT_ALGORITHM = 'RS256';

/**
 * ML-DSA (FIPS 204) JWS algorithms from RFC 9964. Workers verifies them only with the
 * `webcrypto_modern_algorithms` compatibility flag; availability is detected per request.
 */
export const EMA_ML_DSA_JWT_ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

/** JWT signing algorithms supported by the built-in WebCrypto verifier. */
export const EMA_SUPPORTED_JWT_ALGORITHMS = new Set([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'ES256',
  'ES384',
  ...EMA_ML_DSA_JWT_ALGORITHMS,
] as const);

export type EmaSupportedAlg = typeof EMA_SUPPORTED_JWT_ALGORITHMS extends Set<infer Alg> ? Alg : never;

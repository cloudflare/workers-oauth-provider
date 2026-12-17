/**
 * Constants for the experimental Workload Authorization Grant (WAG),
 * draft-carleton-workload-authz-grant.
 *
 * Kept in one place so anyone touching the WAG path sees every magic number.
 * Deployer-facing defaults can be overridden through `WagOptions`.
 */

/** JWT `typ` a WAG must carry (draft §5.1, RFC 8725 §3.11). */
export const WAG_JWT_TYPE = 'oauth-wag+jwt';

/** Grant profile advertised in `authorization_grant_profiles_supported` (draft §8). */
export const WAG_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';

/**
 * Client ID recorded on grants and tokens issued for a WAG. The draft attaches no meaning to
 * `client_id`, so tokens record this reserved value whether or not the request presented a client.
 * It is not a URL, so it is never resolved as a Client ID Metadata Document, and no registered
 * client can hold it, so no client can refresh, exchange or revoke these tokens at the token
 * endpoint. `OAuthHelpers.exchangeToken()`, which a resource server calls itself, accepts them.
 */
export const WAG_CLIENT_ID = WAG_GRANT_PROFILE;

/** Default longest accepted assertion lifetime (`exp - iat`). Claude Tag's grants last 10 minutes. */
export const WAG_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS = 10 * 60;

/** Default lifetime of an access token issued for a WAG. The draft: SHOULD NOT significantly outlive the grant. */
export const WAG_DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 5 * 60;

/**
 * Longest an access token may outlive the grant it was issued for, whatever lifetime is configured.
 * The draft: the server SHOULD NOT issue access tokens that outlive the assertion by a significant
 * period (RFC 7521 §4.1). Equal to the default lifetime, so the default is never cut short.
 */
export const WAG_MAX_ACCESS_TOKEN_OUTLIVES_GRANT_SECONDS = 5 * 60;

/** Default signing algorithms for a registration. Claude Managed Agents and Claude Tag both sign with ES256. */
export const WAG_DEFAULT_JWT_ALGORITHMS = ['ES256'] as const;

/** Storage key prefix for WAG replay markers, separate from ID-JAG's. Stable across versions. */
export const WAG_JTI_KV_PREFIX = 'wag-jti:';

/** `nickname` is display-only; longer values are truncated (draft §5.1: issuers SHOULD keep it to 64). */
export const WAG_NICKNAME_MAX_LENGTH = 64;

/** Path appended to a registration's issuer to find its OpenID Connect discovery document. */
export const WAG_DISCOVERY_PATH = '/.well-known/openid-configuration';

/** Largest discovery document accepted. */
export const WAG_DISCOVERY_MAX_SIZE_BYTES = 64 * 1024;

/** Request timeout for discovery document fetches. */
export const WAG_DISCOVERY_FETCH_TIMEOUT_MS = 10_000;

/**
 * Most issuers the key resolver remembers (discovered `jwks_uri`s, failed discoveries and key
 * sets, each). A registration's issuer equals the grant's unverified `iss`, so a resolver that
 * trusts issuers by pattern would otherwise let requests grow these without limit.
 */
export const WAG_KEY_CACHE_MAX_ENTRIES = 256;

/** Storage-safe prefix of the user ID derived for an agent. */
export const WAG_USER_ID_PREFIX = 'wag-';

import { WorkerEntrypoint } from 'cloudflare:workers';

import {
  AuthorizationError,
  buildOAuthServerCapabilities,
  isValidOAuthScopeToken,
  normalizePkceCodeChallengeMethod,
  validateAuthorizationPkce,
  validateAuthorizationResponseType,
  validateClientCapabilities,
  validatePkceCodeChallengeMethod,
  validateAuthorizationServerScopes,
  withAuthorizationRedirect,
  type OAuthServerCapabilities,
} from './oauth-capabilities';
import { baselineResourceScopes, resolveRequiredScopes, withCorsHeaders } from './oauth-http';
import { OAuthError, type OAuthErrorInternal, type OAuthErrorOptions } from './oauth-error';
export { OAuthError, type OAuthErrorInternal, type OAuthErrorOptions } from './oauth-error';
import {
  fetchClientIdMetadataDocument,
  isClientIdMetadataDocumentUrl,
  requireJsonObject,
  resolveDynamicClientRegistrationMetadata,
  validateRedirectUri,
  validateRegisteredRedirectUris,
  type ClientIdMetadataDocumentFallbackOptions,
  type ResolvedDynamicClientRegistrationMetadata,
} from './oauth-client-metadata';
export type { ClientIdMetadataDocumentFallbackOptions } from './oauth-client-metadata';
import {
  EMA_DEFAULT_CLOCK_SKEW_SECONDS,
  EMA_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS,
  EMA_ID_JAG_GRANT_PROFILE,
  EMA_ID_JAG_JWT_TYPE,
  EMA_JWKS_CACHE_MAX_ENTRIES,
  EMA_MAX_JWT_BYTES,
  EMA_SUPPORTED_JWT_ALGORITHMS,
  type EmaSupportedAlg,
} from './ema/constants';
import {
  JWT_BEARER_CLIENT_ASSERTION_TYPE,
  CLIENT_ASSERTION_ALGORITHMS,
  createClientAssertionVerifier,
  readClientAssertionIssuer,
  type ClientAssertionKeys,
  type ClientAssertionVerifier,
} from './client-assertion';
import { createKvJtiStore } from './ema/jti';
import { createDefaultJwksProvider } from './ema/jwks';
import { parseIdJag } from './ema/parser';
import { emaErrorToWire, err, ok, type EmaValidationError, type Result } from './ema/result';
import { isJwtAlgorithmAvailable, selectJwk, verifyIdJagSignature } from './ema/signature';
import type { EmaJtiStore, EmaJwksProvider, EmaOptions, EmaTrustedIssuer, JsonWebKeySet } from './ema/types';
import {
  computeEmaAccessTokenTTL,
  parseEmaScopeParam,
  resolveTrustedIssuer,
  validateEmaMapperResult,
  validateIdJagClaims,
  validateIdJagHeader,
} from './ema/validators';
import {
  WAG_CLIENT_ID,
  WAG_DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
  WAG_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS,
  WAG_GRANT_PROFILE,
  WAG_JTI_KV_PREFIX,
} from './wag/constants';
import { createWagKeyResolver, type WagKeyResolver } from './wag/keys';
import { wagErrorToWire, type WagValidationError } from './wag/result';
import type { WagOptions, WagRegistration } from './wag/types';
import {
  acceptsWagJwtType,
  capWagAccessTokenTTL,
  deriveWagAgent,
  matchWagRegistration,
  peekAssertionJwtType,
  validateWagClaims,
  validateWagHeader,
  validateWagMapperResult,
  wagReplayScope,
} from './wag/validators';
import {
  foldResourceSchemeAndHost,
  hasAcceptedCanonicalScheme,
  isLoopbackHostname,
  requestCarriesResourceQuery,
  findCoveringResource,
  resourceMatches,
  validateResourceUri,
} from './oauth-resource';

export { AuthorizationError, authorizationErrorRedirect } from './oauth-capabilities';
export type { AuthorizationErrorCode, AuthorizationErrorOptions } from './oauth-capabilities';
export * from './oauth-resource-server';
export type {
  ApprovedConsent,
  ConsentDescription,
  ConsentTransaction,
  DeniedConsent,
  RememberConsentOptions,
  ResumedUpstream,
  UpstreamTransaction,
} from './oauth-consent';
import * as consent from './oauth-consent';
import type {
  ApprovedConsent,
  ConsentDescription,
  ConsentTransaction,
  DeniedConsent,
  RememberConsentOptions,
  ResumedUpstream,
  UpstreamTransaction,
} from './oauth-consent';
import type { OAuthResourceAuth } from './oauth-resource-server';

export type {
  EmaClaimsMapper,
  EmaClaimsMapperInput,
  EmaClaimsMapperResult,
  EmaIdJagClaims,
  EmaOptions,
  EmaReplayMarkInput,
  EmaReplayStore,
  EmaTokenIssuedEvent,
  EmaTrustedIssuer,
  EmaTrustedIssuerResolver,
  EmaTrustedIssuerResolverInput,
} from './ema/types';
export type { EmaValidationError } from './ema/result';
export type {
  WagAgent,
  WagClaims,
  WagClaimsMapper,
  WagClaimsMapperInput,
  WagClaimsMapperResult,
  WagOptions,
  WagRegistration,
  WagRegistrationResolver,
  WagRegistrationResolverInput,
} from './wag/types';
export type { WagValidationError } from './wag/result';

const PROTECTED_RESOURCE_WELL_KNOWN_PREFIX = '/.well-known/oauth-protected-resource';
const NO_CACHE_HEADERS = { 'Cache-Control': 'no-store', Pragma: 'no-cache' } as const;
const BASIC_AUTH_CHALLENGE = 'Basic realm="OAuth"';

// Log CIMD status on module load
const hasStrictlyPublicFetch =
  typeof Cloudflare !== 'undefined' && Cloudflare.compatibilityFlags?.global_fetch_strictly_public === true;

if (!hasStrictlyPublicFetch) {
  console.warn(
    `CIMD (Client ID Metadata Document) is disabled: add '"compatibility_flags": ["global_fetch_strictly_public"]' to your wrangler.jsonc to enable. ` +
      `See: https://developers.cloudflare.com/workers/configuration/compatibility-flags/#global-fetch-strictly-public`
  );
}

// Types

/**
 * The environment bindings the provider itself requires. The deployer's full
 * environment (`Env`) is threaded through alongside this shape so that
 * handlers and callbacks receive their app-specific bindings untouched.
 */
interface ProviderEnv {
  OAUTH_KV: KVNamespace;
}

/**
 * Enum representing the type of handler (ExportedHandler or WorkerEntrypoint)
 */
enum HandlerType {
  EXPORTED_HANDLER,
  WORKER_ENTRYPOINT,
}

/**
 * Enum representing OAuth grant types
 */
export enum GrantType {
  AUTHORIZATION_CODE = 'authorization_code',
  REFRESH_TOKEN = 'refresh_token',
  TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange',
  JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer',
}

/** ExecutionContext with writable props — ctx.props is read-only in types but writable at runtime */
type MutableExecutionContext = Omit<ExecutionContext, 'props'> & { props: any; auth: OAuthResourceAuth };

/**
 * Aliases for either type of Handler that makes .fetch required
 */
type ExportedHandlerWithFetch<Env = Cloudflare.Env, Props = unknown> = ExportedHandler<Env, unknown, unknown, Props> &
  Pick<Required<ExportedHandler<Env, unknown, unknown, Props>>, 'fetch'>;
type WorkerEntrypointWithFetch<Env = Cloudflare.Env, Props = {}> = WorkerEntrypoint<Env, Props> & {
  fetch: NonNullable<WorkerEntrypoint['fetch']>;
};

/**
 * Discriminated union type for handlers
 */
type TypedHandler<Env = Cloudflare.Env> =
  | {
      type: HandlerType.EXPORTED_HANDLER;
      handler: ExportedHandlerWithFetch<Env, any>;
    }
  | {
      type: HandlerType.WORKER_ENTRYPOINT;
      handler: new (ctx: ExecutionContext, env: Env) => WorkerEntrypointWithFetch<Env, any>;
    };

/**
 * Configuration options for the OAuth Provider
 */
/**
 * Registered OAuth 2.0 error codes that the `/token` endpoint may return.
 *
 * Union of:
 *   - RFC 6749 §5.2 (token endpoint)
 *   - RFC 6750 §3.1 (bearer / resource server) — included so callbacks
 *     doing audience validation can use them
 *   - RFC 8693 §2.2.2 (token exchange)
 */
export type OAuthTokenErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'invalid_scope'
  | 'invalid_token'
  | 'insufficient_scope'
  | 'invalid_target'
  | 'server_error'
  | 'temporarily_unavailable';

/**
 * Result of a token exchange callback function.
 * Allows updating the props stored in both the access token and the grant.
 */
export interface TokenExchangeCallbackResult {
  /**
   * New props to be stored specifically with the access token.
   * If not provided but newProps is, the access token will use newProps.
   * If neither is provided, the original props will be used.
   */
  accessTokenProps?: any;

  /**
   * New props to replace the props stored in the grant itself.
   * These props will be used for all future token refreshes.
   * If accessTokenProps is not provided, these props will also be used for the current access token.
   * If not provided, the original props will be used.
   */
  newProps?: any;

  /**
   * Override the default access token TTL (time-to-live) for this specific token.
   * This is especially useful when the application is also an OAuth client to another service
   * and wants to match its access token TTL to the upstream access token TTL.
   * Value should be in seconds.
   */
  accessTokenTTL?: number;

  /**
   * Override the default refresh token TTL (time-to-live) for this specific grant, in seconds:
   * `0` issues no refresh token, anything else must be an integer of at least 60. `undefined`
   * keeps the provider's `refreshTokenTTL`; it never means "no expiry".
   * Applies at authorization code exchange only and is ignored for other grant types, so one
   * callback can return it for every grant; to extend a grant on refresh, return
   * `refreshTokenIdleTTL`.
   */
  refreshTokenTTL?: number;
  /**
   * Idle lifetime for this grant's refresh token, in seconds from this refresh. The
   * grant then expires that long after this refresh unless it is refreshed again. Applies to
   * refresh token exchange only and is ignored for other grant types. Overrides the provider's
   * `refreshTokenIdleTTL` for this refresh.
   *
   * Useful when the Worker is itself an OAuth client and has just rotated an upstream
   * refresh token: return the upstream lifetime and the grant lives exactly as long as
   * the credentials it proxies. Must be an integer of at least 60 seconds.
   */
  refreshTokenIdleTTL?: number;

  /**
   * Optional scopes for the new access token. Values outside the scope ceiling
   * for the current grant flow are ignored. If omitted, the effective requested
   * scopes are used.
   */
  accessTokenScope?: string[];

  /**
   * Permit a token exchange whose authenticated client differs from the client the
   * subject token's grant was issued to. Cross-client exchange is rejected with
   * `invalid_request` unless the callback returns `true` here, so impersonation
   * across clients is always a deliberate policy decision.
   */
  allowCrossClientExchange?: boolean;
}

/**
 * Options for token exchange callback functions
 */
export interface TokenExchangeCallbackOptions<Env = Cloudflare.Env> {
  /**
   * The type of grant being processed.
   */
  grantType: GrantType;

  /**
   * Client authenticated on this token request. For `authorization_code` and
   * `refresh_token` it is always the grant's client. For token exchange it is the
   * exchanging client, which may differ from {@link subjectClientId}.
   */
  clientId: string;

  /**
   * Client the underlying grant was issued to. Equal to `clientId` except during a
   * cross-client token exchange, which the callback must explicitly allow with
   * {@link TokenExchangeCallbackResult.allowCrossClientExchange}.
   */
  subjectClientId: string;

  /**
   * User who authorized this grant
   */
  userId: string;

  /**
   * Identifier of the grant record this callback is operating on. Stable across
   * refreshes for the lifetime of the grant. Pass this together with `userId`
   * to {@link OAuthHelpers.revokeGrant} when the callback decides the grant
   * should be torn down (for example, after an upstream refresh fails with a
   * terminal error code).
   */
  grantId: string;

  /**
   * List of scopes on the underlying authorization grant.
   */
  scope: string[];

  /**
   * Effective scopes selected for this token before applying the callback result.
   */
  requestedScope: string[];

  /** Canonical protected resource selected for this grant and token. */
  resource: string;

  /**
   * Application-specific properties currently associated with this grant
   */
  props: any;

  /**
   * The Worker's environment for this request, so the callback can reach secrets and bindings
   * (an upstream provider's client secret, say) without the provider being rebuilt per request.
   */
  env: Env;
}

/**
 * Options for the client registration callback (RFC 7591).
 */
export interface ClientRegistrationCallbackOptions {
  /**
   * Parsed client metadata from the registration request body.
   *
   * Note: This is the raw JSON body. RFC 7591 §3.1.1 `software_statement` claims
   * are NOT currently merged in by the library — if `software_statement` is present
   * the callback is responsible for verifying the JWT and applying its claims.
   */
  clientMetadata: Record<string, unknown>;
  /**
   * A clone of the registration HTTP request. The body has not been consumed,
   * so the callback may call `request.text()` / `request.json()` if needed
   * (e.g. to validate a signature over the raw body).
   */
  request: Request;
}

/**
 * Result of the client registration callback.
 *
 * Return `undefined`/nothing to allow registration. Return an object to reject
 * registration. By default, rejection follows RFC 7591 §3.2.2:
 * `invalid_client_metadata` with HTTP 400.
 */
export interface ClientRegistrationCallbackResult {
  /**
   * OAuth error code when rejecting. Defaults to `invalid_client_metadata`.
   * For non-metadata rejections (e.g. missing initial access token, untrusted
   * origin), set this to a more specific code such as `access_denied` or
   * `invalid_token`.
   */
  code?: string;
  /** Error description when rejecting. */
  description?: string;
  /**
   * HTTP status code when rejecting. Defaults to 400. Override for auth-style
   * failures (e.g. 401 for missing IAT, 403 for policy denial).
   */
  status?: number;
}

/**
 * Input parameters for the resolveExternalToken callback function
 */
export interface ResolveExternalTokenInput<Env = Cloudflare.Env> {
  /**
   * The token string that was provided in the Authorization header
   */
  token: string;

  /**
   * The original HTTP request
   */
  request: Request;

  /**
   * Cloudflare Worker environment variables
   */
  env: Env;
}

/**
 * Result returned from the resolveExternalToken callback function
 */
export interface ResolveExternalTokenResult {
  /**
   * Application-specific properties that will be passed to the API handlers.
   * These properties are set in the execution context (`ctx.props`) after the
   * external bearer credential is validated.
   */
  props: any;

  /**
   * Protected resource audience established by the external validator.
   *
   * A JWT may carry this value as an `aud` claim. For an opaque API token or
   * PAT, the callback can supply the local resource URI as policy after
   * successful validation. This value is required and must identify the
   * configured canonical `resourceMetadata.resource`: ASCII case in the scheme
   * and host is folded and an empty path equals `/`, while port, path, query,
   * and trailing slash are compared exactly.
   */
  audience: string;
}

/** RFC 9728 metadata owned by one protected resource server. */
export interface OAuthProtectedResourceMetadata {
  /**
   * The protected resource identifier HTTPS URL (RFC 9728 `resource` field).
   * Configure an RFC 3986-safe HTTPS producer URL with lowercase scheme/host
   * and no userinfo, default port, fragment, or dot segments.
   */
  resource: string;

  /**
   * Authorization server issuers that can issue tokens for this resource.
   * In the legacy combined configuration this defaults to the token endpoint
   * origin. In the role-based configuration it defaults to the configured AS
   * issuer.
   */
  authorization_servers?: string[];

  /**
   * Minimal scopes required for basic protected-resource functionality.
   * @deprecated Use `requiredScopes`, which this becomes on the wire. Setting both is refused.
   */
  scopes_supported?: string[];

  /** Methods by which bearer tokens can be presented. Defaults to `["header"]`. */
  bearer_methods_supported?: string[];

  /** Human-readable name for this resource. */
  resource_name?: string;
}

/**
 * Existing combined authorization-server and protected-resource configuration.
 * This shape remains supported in 1.0 and is normalized to a one-resource
 * role-based provider internally.
 */
export interface OAuthProviderOptions<Env = Cloudflare.Env> {
  /**
   * URL(s) for API routes. Requests with URLs starting with any of these prefixes
   * will be treated as API requests and require a valid access token.
   * Can be a single route or an array of routes. Each route can be a full URL or just a path.
   *
   * Used with `apiHandler` for the single-handler configuration. This is incompatible with
   * the `apiHandlers` property. You must use either `apiRoute` + `apiHandler` OR `apiHandlers`, not both.
   */
  apiRoute?: string | string[];

  /**
   * Handler for API requests that have a valid access token.
   * This handler will receive the authenticated user properties in ctx.props.
   * Can be either an ExportedHandler object with a fetch method or a class extending WorkerEntrypoint.
   *
   * Used with `apiRoute` for the single-handler configuration. This is incompatible with
   * the `apiHandlers` property. You must use either `apiRoute` + `apiHandler` OR `apiHandlers`, not both.
   */
  apiHandler?:
    | ExportedHandlerWithFetch<Env>
    | (new (ctx: ExecutionContext, env: Env) => WorkerEntrypointWithFetch<Env>);

  /**
   * Map of API routes to their corresponding handlers for the multi-handler configuration.
   * The keys are the API routes (strings only, not arrays), and the values are the handlers.
   * Each route can be a full URL or just a path, and each handler can be either an ExportedHandler
   * object with a fetch method or a class extending WorkerEntrypoint.
   *
   * This is incompatible with the `apiRoute` and `apiHandler` properties. You must use either
   * `apiRoute` + `apiHandler` (single-handler configuration) OR `apiHandlers` (multi-handler
   * configuration), not both.
   */
  apiHandlers?: Record<
    string,
    ExportedHandlerWithFetch<Env> | (new (ctx: ExecutionContext, env: Env) => WorkerEntrypointWithFetch<Env>)
  >;

  /**
   * Handler for all non-API requests or API requests without a valid token.
   * Can be either an ExportedHandler object with a fetch method or a class extending WorkerEntrypoint.
   */
  defaultHandler: ExportedHandler<Env> | (new (ctx: ExecutionContext, env: Env) => WorkerEntrypointWithFetch<Env>);

  /**
   * URL of the OAuth authorization endpoint where users can grant permissions.
   * This URL is used in OAuth metadata and is not handled by the provider itself.
   */
  authorizeEndpoint: string;

  /**
   * URL of the token endpoint which the provider will implement.
   * This endpoint handles token issuance, refresh, and revocation.
   */
  tokenEndpoint: string;

  /**
   * Optional URL for the client registration endpoint.
   * If provided, the provider will implement dynamic client registration.
   */
  clientRegistrationEndpoint?: string;

  /**
   * Time-to-live for access tokens in seconds.
   * Defaults to 1 hour (3600 seconds) if not specified.
   */
  accessTokenTTL?: number;

  /**
   * Time-to-live for refresh tokens in seconds.
   * Defaults to 30 days (2,592,000 seconds).
   * Set to 0 to disable refresh tokens entirely.
   * Set to `undefined` explicitly for refresh tokens that never expire.
   * Anything else must be an integer of at least 60 seconds (Cloudflare KV's minimum expiration window).
   * For example: 3600 = 1 hour, 2592000 = 30 days
   */
  refreshTokenTTL?: number;

  /**
   * Idle lifetime for refresh tokens in seconds. When set, every successful refresh
   * moves the grant's expiry to this many seconds after the refresh, so a grant lives
   * for as long as the client keeps using it and expires once it has been idle for
   * this long. `refreshTokenTTL` still sets the lifetime of a new grant, and
   * `tokenExchangeCallback` can override the idle lifetime per refresh by returning
   * `refreshTokenIdleTTL`. Must be an integer of at least 60 seconds.
   *
   * Leave unset for a fixed lifetime, where a grant expires `refreshTokenTTL` seconds
   * after the code exchange however often it is refreshed.
   */
  refreshTokenIdleTTL?: number;

  /**
   * Time-to-live for dynamically registered clients in seconds.
   * Defaults to 90 days (7,776,000 seconds).
   * Clients created via the DCR endpoint will automatically expire after this duration.
   * Clients created via `OAuthHelpers.createClient()` are not affected by this setting.
   * Set to `undefined` explicitly for clients that never expire; otherwise an integer of at
   * least 60 seconds (Cloudflare KV's minimum expiration window).
   */
  clientRegistrationTTL?: number;

  /**
   * Scopes supported by the authorization server.
   * These are advertised only in authorization server metadata; configure a resource's
   * required scopes separately, with `requiredScopes`.
   */
  scopesSupported?: string[];

  /**
   * Controls whether OAuth 2.0 Token Exchange (RFC 8693) is allowed.
   * When false, the token exchange grant type will not be advertised in metadata
   * and token exchange requests will be rejected.
   * Defaults to false.
   */
  allowTokenExchangeGrant?: boolean;

  /**
   * Experimental support for the MCP Enterprise-Managed Authorization extension.
   * When enabled, the token endpoint accepts ID-JAG assertions using the JWT bearer
   * grant type (`urn:ietf:params:oauth:grant-type:jwt-bearer`).
   *
   * This feature is opt-in because the MCP extension and underlying OAuth drafts are
   * still evolving. Trusted issuers and a claim mapper are required.
   */
  enterpriseManagedAuthorization?: EmaOptions<Env>;

  /**
   * Experimental support for the Workload Authorization Grant (draft-carleton-workload-authz-grant).
   * When enabled, the token endpoint accepts grants signed by a trusted Workload Identity
   * Provider that name one agent, using the JWT bearer grant type, with no client registration.
   * Tokens issued this way carry no refresh token.
   *
   * This feature is opt-in because the draft is still evolving. Trusted issuers and a claim
   * mapper are required. Can be combined with `enterpriseManagedAuthorization`: assertions are
   * routed by their JWT `typ` header.
   */
  workloadAuthorizationGrant?: WagOptions<Env>;

  /**
   * Controls whether public clients (clients without a secret, like SPAs) can register via the
   * dynamic client registration endpoint. When true, only confidential clients can register.
   * Note: Creating public clients via the OAuthHelpers.createClient() method is always allowed.
   * Defaults to false.
   */
  disallowPublicClientRegistration?: boolean;

  /**
   * Called during DCR (RFC 7591) before the client is stored. Return void/undefined
   * to allow registration, or return an object to reject it.
   */
  clientRegistrationCallback?: (
    options: ClientRegistrationCallbackOptions
  ) => Promise<ClientRegistrationCallbackResult | void> | ClientRegistrationCallbackResult | void;

  /**
   * Optional callback function that is called during token exchange.
   * This allows updating the props stored in both the access token and the grant.
   * For example, if the application itself is also a client to some other OAuth API,
   * it may want to perform the equivalent upstream token exchange, and store the result in the props.
   *
   * The callback can return new props values that will be stored with the token or grant.
   * If the callback returns nothing or undefined for a props field, the original props will be used.
   */
  tokenExchangeCallback?: (
    options: TokenExchangeCallbackOptions<Env>
  ) => Promise<TokenExchangeCallbackResult | void> | TokenExchangeCallbackResult | void;

  /**
   * Optional callback called when a provided bearer credential was not found
   * in the internal KV. It can validate an external OAuth access token, opaque
   * API token, personal access token (PAT), or another bearer credential and
   * set the application props passed to the protected handler.
   *
   * Return props to authenticate the request, or `null` for a generic `invalid_token` response.
   * Throw this package's exported {@link ExternalTokenError} to return an intentional
   * structured error response for an upstream validation failure.
   * All other thrown errors, including {@link OAuthError}, remain unexpected
   * failures and are re-thrown for backwards compatibility.
   */
  resolveExternalToken?: (input: ResolveExternalTokenInput<Env>) => Promise<ResolveExternalTokenResult | null>;

  /**
   * Optional callback function that is called whenever the OAuthProvider returns an error response.
   * This allows the client to emit notifications or perform other actions when an error occurs.
   *
   * If the function returns a Response, that will be used in place of the OAuthProvider's default one.
   *
   * `internal` carries the stable, server-side-only reason for the error — often more
   * specific than what the wire deliberately reveals (RFC 6749 §5.2), e.g. which refresh-token
   * check failed or which EMA validation fired. It is never placed on the wire. See
   * {@link OAuthErrorInternal}.
   *
   * `request` (when present) is the HTTP request that produced the error response, so the
   * callback can correlate the error with per-request state such as request-keyed telemetry.
   * Currently populated for CIMD metadata fetch failures at the token endpoint. Backwards
   * compatible in the same way as `internal`.
   */
  onError?: (error: {
    code: string;
    description: string;
    status: number;
    headers: Record<string, string>;
    internal: OAuthErrorInternal;
    request?: Request;
  }) => Response | void;

  /**
   * Let authorization requests use RFC 8252 private-use URI scheme redirect URIs (for example
   * `com.example.app:/oauth`), for native apps. By default a request's redirect URI must use
   * `https`, or `http` on a loopback host, as MCP and OAuth 2.1 require; remote `http` is never
   * accepted. Without this option a client can still register private-use URIs next to a compliant
   * one (Cursor does), but no request can use them.
   */
  allowPrivateUseRedirectUris?: boolean;

  /**
   * Explicitly enable Client ID Metadata Document (CIMD) support.
   * When true, URL-formatted client_ids will be fetched as metadata documents.
   * Requires the 'global_fetch_strictly_public' compatibility flag.
   * Defaults to false.
   */
  clientIdMetadataDocumentEnabled?: boolean;

  /**
   * The last-good copy of each Client ID Metadata Document, used while the document's host is
   * down. By default, or with `true`, every client's copy is kept in `OAUTH_KV` for 24 hours. Pass an object to
   * shorten that or limit it to clients you choose, or `false` to keep no copy.
   */
  clientIdMetadataDocumentFallback?: ClientIdMetadataDocumentFallbackOptions | boolean;

  /**
   * Prefix for the cookies the consent and upstream helpers set (`<prefix>consent`,
   * `<prefix>upstream`, `<prefix>approvals`). Must start with `__Host-`, which keeps them
   * `Secure`, host-only and `Path=/`. Defaults to `__Host-oauth-`.
   */
  cookiePrefix?: string;

  /**
   * Metadata for RFC 9728 OAuth 2.0 Protected Resource Metadata.
   * Controls the response served at /.well-known/oauth-protected-resource.
   */
  resourceMetadata: OAuthProtectedResourceMetadata;

  /**
   * The scopes required for accessing this resource (MCP: the minimal set for basic use). Published
   * as its protected resource metadata's `scopes_supported` and named in the `401` challenge, so
   * clients request them first; not the authorization server's catalogue, `scopesSupported`.
   * Operations that need more ask for it with `insufficientScope()` (step-up). `offline_access` is
   * removed automatically. Leave unset when your consent page picks the scopes.
   *
   * Advertised, not enforced: the handler decides whether a token is sufficient (`ctx.auth.scope`),
   * because only it knows the deployment's scope hierarchy (a broader scope implying a narrower
   * one), which MCP requires servers to honour.
   */
  requiredScopes?: string[];
}

/** Where the split server's endpoints are unless configured otherwise, under the issuer. */
const DEFAULT_AUTHORIZE_PATH = '/authorize';
const DEFAULT_TOKEN_PATH = '/oauth/token';

/** The authorization-server role when one Worker hosts several MCP resources. */
interface OAuthAuthorizationServerConfiguration {
  /** Canonical RFC 8414 issuer. Its origin gates authorization-server routes. */
  issuer: string;

  /** Every canonical protected resource this authorization server issues tokens for. */
  resources: readonly string[];

  /** Authorization endpoint advertised by the AS. Defaults to `${issuer}/authorize`. */
  authorizeEndpoint?: string;

  /** Token and revocation endpoint implemented by the provider. Defaults to `${issuer}/oauth/token`. */
  tokenEndpoint?: string;

  /** Optional dynamic client registration endpoint. */
  clientRegistrationEndpoint?: string;

  /**
   * Resource selected when a new authorization request omits `resource`.
   * Omit this in a multi-resource deployment to require clients to choose.
   * A single-resource deployment automatically uses its sole resource.
   */
  defaultResource?: string;

  /**
   * Server-controlled destination for grants created before resource binding.
   * An unbound refresh token cannot choose a resource supplied by the client.
   * A single-resource deployment automatically uses its sole resource.
   */
  legacyGrantResource?: string;
}

/** Internal AS-only constructor shape behind the functional public API. */
type InternalOAuthAuthorizationServerOptions<Env = Cloudflare.Env> = Omit<
  OAuthProviderOptions<Env>,
  | 'apiRoute'
  | 'apiHandler'
  | 'apiHandlers'
  | 'defaultHandler'
  | 'authorizeEndpoint'
  | 'tokenEndpoint'
  | 'clientRegistrationEndpoint'
  | 'resourceMetadata'
  | 'requiredScopes'
> & {
  authorizationServer: OAuthAuthorizationServerConfiguration;
};

/**
 * Functional authorization-server surface for the role-based API.
 * The application owns the interactive authorization route and uses
 * `getOAuthApi()` to parse and complete it; `fetch()` serves protocol-owned AS
 * endpoints such as metadata, token, revocation, and optional registration.
 */
export type OAuthAuthorizationServerOptions<Env = Cloudflare.Env> = Omit<
  OAuthProviderOptions<Env>,
  | 'apiRoute'
  | 'apiHandler'
  | 'apiHandlers'
  | 'defaultHandler'
  | 'authorizeEndpoint'
  | 'tokenEndpoint'
  | 'resourceMetadata'
  | 'requiredScopes'
  | 'resolveExternalToken'
> & {
  /** Canonical RFC 8414 issuer. */
  issuer: string;

  /**
   * Your authorization endpoint, advertised in metadata. Route it before calling `fetch()`;
   * `parseAuthRequest()` rejects requests that arrive anywhere else, so a mismatch fails on the
   * first request. Defaults to `${issuer}/authorize`. A path is on the issuer's origin.
   */
  authorizeEndpoint?: string;

  /**
   * The token endpoint, which also handles revocation, served by `fetch()` and advertised in
   * metadata. Defaults to `${issuer}/oauth/token`. A path is on the issuer's origin.
   */
  tokenEndpoint?: string;

  /**
   * Canonical identifiers of every protected resource this authorization server issues
   * tokens for, whether hosted in this Worker through `OAuthResourceServer` or by another
   * Worker or service. At least one is required. The registry is fixed at construction,
   * so `defaultResource` and `legacyGrantResource` are checked before the first request,
   * and `validateToken()` rejects for a resource that is not listed.
   */
  resources: readonly string[];

  /** Resource selected for a new authorization request that omits `resource`. */
  defaultResource?: string;

  /**
   * Migration destination for pre-resource grants and access tokens. Changing it
   * re-targets every surviving unbound record, so keep it fixed for the migration window.
   */
  legacyGrantResource?: string;
};

/** Audience-checked token context suitable for a private Service Binding. */
export interface ValidatedAccessToken<T = any> {
  props: T;
  audience: string;
  expiresAt: number;
  scope: string[];
  userId: string;
  clientId: string;
}

/**
 * The RPC surface a `WorkerEntrypoint` exposes around {@link OAuthAuthorizationServer.validateToken},
 * as a resource Worker sees it through a Service Binding. Hand a resource server the bound
 * method as its validator: `validateToken: (env) => env.AUTH_SERVER.validateToken`.
 */
export interface AuthorizationServerBinding<Props = any> {
  validateToken(resource: string, token: string): Promise<ValidatedAccessToken<Props> | null>;
}

// Using ExportedHandler from Cloudflare Workers Types for both API and default handlers
// This is Cloudflare's built-in type for Workers handlers with a fetch method
// For ApiHandler, ctx will include ctx.props with user properties

/**
 * Helper methods for OAuth operations provided to handler functions
 */
export interface OAuthHelpers {
  /**
   * Parses an OAuth authorization request from the HTTP request
   * @param request - The HTTP request containing OAuth parameters
   * @returns The parsed authorization request parameters
   * @throws Error when the response type is missing, unsupported, or not registered for the client
   * @throws {@link CimdFetchError} when the client ID is a CIMD URL whose document cannot be resolved
   */
  parseAuthRequest(request: Request): Promise<AuthRequest>;

  /**
   * Looks up a client by its client ID
   * @param clientId - The client ID to look up
   * @returns A Promise resolving to the client info, or null if the client does not exist
   * @throws {@link CimdFetchError} when the client ID is a CIMD URL whose document cannot be resolved
   */
  lookupClient(clientId: string): Promise<ClientInfo | null>;

  /**
   * Completes an authorization request by creating a grant and authorization code
   * @param options - Options specifying the grant details
   * @returns A Promise resolving to an object containing the redirect URL
   * @throws Error when the request's response type is not permitted
   * @throws {@link CimdFetchError} when the client ID is a CIMD URL whose document cannot be resolved
   */
  completeAuthorization(options: CompleteAuthorizationOptions): Promise<{ redirectTo: string }>;

  /**
   * The facts a consent page must show for a request: the client's name (and, for a Client ID
   * Metadata Document client, its verified domain), the redirect URI's hostname, whether it goes
   * to a local app, and the scopes. Every string may come from the client: escape it.
   * @throws CimdFetchError when the client's metadata document cannot be resolved
   */
  describeConsent(authRequest: AuthRequest): Promise<ConsentDescription>;

  /**
   * Whether an approval remembered by `approveConsent(…, { remember })` covers this request: the
   * same client, redirect URI and resource, asking for a subset of the approved scopes. Pass the
   * same `secret`, and the same `subject` if the approval was bound to a user. Don't call it to ask
   * on every authorization.
   */
  isConsentRemembered(
    request: Request,
    authRequest: AuthRequest,
    remember: Pick<RememberConsentOptions, 'secret' | 'subject'>
  ): Promise<boolean>;

  /**
   * Start a consent page for a request. Render your page with `handle` in the form and send
   * `headers` with it: they bind the handle to this browser and forbid framing the page.
   */
  beginConsent(authRequest: AuthRequest): Promise<ConsentTransaction>;

  /**
   * Accept the consent form. `handle` is the value your form posted; the browser's binding cookie
   * must match it, and it works once. `scope` is what the user approved: fewer or more than the
   * client requested, each one in `scopesSupported`. `remember` stores the approval in a signed
   * cookie for `isConsentRemembered()`. Send the returned `headers` on the next response.
   * @throws AuthorizationError when the handle is missing, unbound, expired, or already used
   */
  approveConsent(
    request: Request,
    handle: string,
    options?: { scope?: string[]; remember?: RememberConsentOptions }
  ): Promise<ApprovedConsent>;

  /**
   * Decline the consent form: consumes the handle like `approveConsent()` and returns the redirect
   * back to the client with `error=access_denied`, its `state` and `iss`. Send `headers` with the
   * redirect (they include `Location`).
   * @throws AuthorizationError when the handle is missing, unbound, expired, or already used
   */
  denyConsent(request: Request, handle: string, options?: { description?: string }): Promise<DeniedConsent>;

  /**
   * Save an approved request before redirecting to a third-party provider, and get the `state`
   * to send it. Call only after consent. `data` is returned at the callback, e.g. a PKCE verifier.
   * Pass `headers` to add the binding cookie to headers you are already sending.
   */
  beginUpstream(
    authRequest: AuthRequest,
    options?: { data?: unknown; headers?: Headers }
  ): Promise<UpstreamTransaction>;

  /**
   * At the third-party provider's callback, recover the approved request and your `data` from the
   * `state` parameter. The browser's binding cookie must match, and it works once.
   * @throws AuthorizationError when `state` is missing, unbound, expired, or already used
   */
  finishUpstream<Data = unknown>(request: Request): Promise<ResumedUpstream<Data>>;

  /**
   * Creates a new OAuth client
   * @param clientInfo - Partial client information to create the client with
   * @returns A Promise resolving to the created client info
   */
  createClient(clientInfo: Partial<ClientInfo>): Promise<ClientInfo>;

  /**
   * Lists all registered OAuth clients with pagination support
   * @param options - Optional pagination parameters (limit and cursor)
   * @returns A Promise resolving to the list result with items and optional cursor
   */
  listClients(options?: ListOptions): Promise<ListResult<ClientInfo>>;

  /**
   * Updates an existing OAuth client. Redirect URIs, grant types and response types are held to
   * the same rules as registration. Client ID Metadata Document clients can't be updated here:
   * their document owns their metadata.
   * @param clientId - The ID of the client to update
   * @param updates - Partial client information with fields to update
   * @returns A Promise resolving to the updated client info, or null if not found
   * @throws Error when an update breaks the redirect URI policy or names an unsupported grant or response type
   * @throws TypeError for a Client ID Metadata Document client while CIMD is enabled
   */
  updateClient(clientId: string, updates: Partial<ClientInfo>): Promise<ClientInfo | null>;

  /**
   * Deletes an OAuth client, then revokes its grants and tokens across all users. The client
   * can no longer authenticate, authorize or refresh as soon as the call starts. Access tokens
   * it already holds stay valid until revocation reaches them or they expire (`accessTokenTTL`):
   * validating an access token reads only the token record, never the client. If revocation is
   * cut short (for example by a subrequest limit on a very large namespace), the call throws;
   * call it again to continue, and `purgeExpiredData()` also removes the leftovers, which are
   * orphaned grants by then.
   * For a Client ID Metadata Document client there is no stored record: this revokes its grants,
   * and the client can authorize again as long as its document resolves.
   * @param clientId - The ID of the client to delete
   * @returns A Promise resolving when the client and all its grants are gone.
   */
  deleteClient(clientId: string): Promise<void>;

  /**
   * Lists all authorization grants for a specific user with pagination support
   * Returns a summary of each grant without sensitive information
   * @param userId - The ID of the user whose grants to list
   * @param options - Optional pagination parameters (limit and cursor)
   * @returns A Promise resolving to the list result with grant summaries and optional cursor
   */
  listUserGrants(userId: string, options?: ListOptions): Promise<ListResult<GrantSummary>>;

  /**
   * Revokes an authorization grant
   * @param grantId - The ID of the grant to revoke
   * @param userId - The ID of the user who owns the grant
   * @returns A Promise resolving when the revocation is confirmed.
   */
  revokeGrant(grantId: string, userId: string): Promise<void>;

  /**
   * Decodes a token and returns token data with decrypted props
   * @param token - The token
   * @returns Promise resolving to token data with decrypted props, or null if token is invalid
   */
  unwrapToken<T = any>(token: string): Promise<TokenSummary<T> | null>;

  /**
   * Exchanges an existing access token for a new one with modified characteristics
   * Implements OAuth 2.0 Token Exchange (RFC 8693)
   * @param options - Options for token exchange including subject token and optional modifications
   * @returns Promise resolving to token response with new access token
   * @throws {@link CimdFetchError} when the grant's client ID is a CIMD URL whose document cannot be resolved
   */
  exchangeToken(options: ExchangeTokenOptions): Promise<TokenResponse>;

  /**
   * Purges expired and orphaned data from the KV namespace.
   * Designed to be called from a scheduled handler (Cron Trigger) for periodic cleanup.
   * Processes records in configurable batches to stay within Cloudflare's subrequest limits.
   *
   * Performs two sweep phases:
   * 1. Grant sweep: removes orphaned grants (client deleted) and expired grants (defense-in-depth for KV TTL)
   * 2. Token sweep: removes orphaned tokens (grant deleted) as defense-in-depth
   *
   * Safe to call repeatedly — deleted records disappear from KV, so subsequent invocations
   * naturally process fresh records without needing a persisted cursor.
   *
   * @param options - Optional configuration for batch size and which purge types to enable
   * @returns Statistics about what was checked and purged, and whether the full scan completed
   */
  purgeExpiredData(options?: PurgeOptions): Promise<PurgeResult>;
}

/**
 * Options for token exchange operations (RFC 8693)
 */
export interface ExchangeTokenOptions {
  /**
   * The subject token to exchange (existing access token)
   */
  subjectToken: string;

  /**
   * Optional requested scopes for the new token. Issued scopes are limited to the subject token's scopes.
   */
  scope?: string[];

  /**
   * Optional canonical target audience/resource for the new token (maps to the
   * resource parameter per RFC 8707). When present, it must match the
   * provider's configured resource.
   */
  aud?: string;

  /**
   * Optional TTL override for the new token in seconds (must not exceed subject token's remaining lifetime)
   */
  expiresIn?: number;
}

/**
 * Parsed OAuth authorization request parameters
 */
export interface AuthRequest {
  /**
   * OAuth response type (e.g., "code" for authorization code flow)
   */
  responseType: string;

  /**
   * Client identifier for the OAuth client
   */
  clientId: string;

  /**
   * URL to redirect to after authorization
   */
  redirectUri: string;

  /**
   * Array of requested permission scopes
   */
  scope: string[];

  /**
   * Client state value to be returned in the redirect
   */
  state: string;

  /**
   * PKCE code challenge (RFC 7636)
   */
  codeChallenge?: string;

  /**
   * PKCE code challenge method (plain or S256)
   */
  codeChallengeMethod?: string;

  /**
   * Canonical target resource (RFC 8707). Parsed authorization requests
   * always contain the provider's configured resource.
   */
  resource?: string;

  /**
   * Authorization server issuer recorded while parsing this request.
   * Include it as `iss` in successful and error authorization responses.
   */
  issuer?: string;
}

/**
 * OAuth client registration information
 */
export interface ClientInfo {
  /**
   * Unique identifier for the client
   */
  clientId: string;

  /**
   * Secret used to authenticate the client (stored as a hash)
   * Only present for confidential clients; undefined for public clients.
   */
  clientSecret?: string;

  /**
   * List of allowed redirect URIs for the client
   */
  redirectUris: string[];

  /**
   * Human-readable name of the client application
   */
  clientName?: string;

  /**
   * URL to the client's logo
   */
  logoUri?: string;

  /**
   * URL to the client's homepage
   */
  clientUri?: string;

  /**
   * URL to the client's privacy policy
   */
  policyUri?: string;

  /**
   * URL to the client's terms of service
   */
  tosUri?: string;

  /**
   * URL to the client's JSON Web Key Set for validating signatures
   */
  jwksUri?: string;

  /**
   * RFC 7591 §2.2 internationalized variants of the human-readable client
   * metadata fields, keyed by the raw member name including its BCP 47 language
   * tag (e.g. `"client_name#ja"`, `"tos_uri#fr"`).
   *
   * Only the human-readable fields the RFC names are captured here:
   * `client_name`, `client_uri`, `logo_uri`, `tos_uri`, and `policy_uri`.
   * The canonical (un-tagged) values continue to live in their own typed
   * fields above; this map holds only the locale-specific variants so that
   * consumers can perform their own locale selection.
   */
  i18n?: Record<string, string>;

  /**
   * List of email addresses for contacting the client developers
   */
  contacts?: string[];

  /**
   * List of grant types the client supports
   */
  grantTypes?: string[];

  /**
   * List of response types the client supports
   */
  responseTypes?: string[];

  /**
   * Unix timestamp when the client was registered
   */
  registrationDate?: number;

  /**
   * The authentication method used by the client at the token endpoint.
   * Values include:
   * - 'client_secret_basic': Uses HTTP Basic Auth with client ID and secret (default for confidential clients)
   * - 'client_secret_post': Uses POST parameters for client authentication
   * - 'none': Used for public clients that can't securely store secrets (SPAs, mobile apps, etc.)
   *
   * Public clients use 'none', while confidential clients use either 'client_secret_basic' or 'client_secret_post'.
   */
  tokenEndpointAuthMethod: string;
}

interface StoredClientInfo extends ClientInfo {
  /** Present only when tokenEndpointAuthMethod was explicitly selected. */
  authMethodExplicit?: true;
  /**
   * When the record's KV expiration falls, as Unix seconds. Present only on records
   * written under `clientRegistrationTTL`, which is what marks a registration as one the
   * provider may renew while it is in use. `createClient()` records never carry it.
   */
  registrationExpiresAt?: number;
  /**
   * Every method a Client ID Metadata Document client may present, weakest first, so
   * `tokenEndpointAuthMethod` is its first entry. Resolved per request, never stored.
   */
  tokenEndpointAuthMethods?: string[];
  /** Keys that verify a Client ID Metadata Document client's `private_key_jwt` assertions. */
  clientAssertionKeys?: ClientAssertionKeys;
}

function toPublicClientInfo(client: StoredClientInfo): ClientInfo {
  const {
    authMethodExplicit: _explicit,
    registrationExpiresAt: _expiry,
    tokenEndpointAuthMethods: _methods,
    clientAssertionKeys: _keys,
    ...publicClient
  } = client;
  return publicClient;
}

/** Token endpoint parameters that carry client authentication (RFC 6749 §2.3, RFC 7521 §4.2). */
const CLIENT_AUTHENTICATION_PARAMETERS = new Set([
  'client_id',
  'client_secret',
  'client_assertion',
  'client_assertion_type',
]);

function isClientAuthMethodAllowed(
  client: StoredClientInfo,
  presentedMethod: string,
  isClientMetadataDocument: boolean
): boolean {
  if (presentedMethod === client.tokenEndpointAuthMethod) return true;
  if (isClientMetadataDocument && client.tokenEndpointAuthMethods?.includes(presentedMethod)) return true;

  const isSecretMethod = (method: string): boolean =>
    method === 'client_secret_basic' || method === 'client_secret_post';
  return (
    !isClientMetadataDocument &&
    client.authMethodExplicit === undefined &&
    isSecretMethod(client.tokenEndpointAuthMethod) &&
    isSecretMethod(presentedMethod)
  );
}

/**
 * Options for completing an authorization request
 */
export interface CompleteAuthorizationOptions {
  /**
   * The original parsed authorization request
   */
  request: AuthRequest;

  /**
   * Identifier for the user granting the authorization. Must be non-empty and must not contain
   * `:`, which separates the parts of issued tokens and storage keys; encode namespaced or
   * composite IDs first (for example `encodeURIComponent('tenant:user')`).
   */
  userId: string;

  /**
   * Application-specific metadata to associate with this grant
   */
  metadata: any;

  /**
   * List of scopes that were actually granted (may differ from requested scopes)
   */
  scope: string[];

  /**
   * Application-specific properties to include with API requests
   * authorized by this grant
   */
  props: any;

  /**
   * Revokes the user's existing grants for this client and resource after storing
   * the new grant, so the user holds one grant per client and resource. This prevents
   * stale tokens from causing infinite re-auth loops when props change.
   * Set to false to allow multiple concurrent grants per user+client.
   *
   * Defaults to true, except for a Client ID Metadata Document client (an https URL
   * client_id, with `clientIdMetadataDocumentEnabled` on), where it defaults to false.
   * That client_id is shared by every installation and connection of the client, so the
   * earlier grants may belong to another device or agent that is still in use. Setting
   * it to true for such a client signs the user out of all of them for this resource.
   */
  revokeExistingGrants?: boolean;
}

/**
 * Authorization grant record
 */
export interface Grant {
  /**
   * Unique identifier for the grant
   */
  id: string;

  /**
   * Client that received this grant
   */
  clientId: string;

  /**
   * User who authorized this grant
   */
  userId: string;

  /**
   * List of scopes that were granted
   */
  scope: string[];

  /**
   * Application-specific metadata associated with this grant
   */
  metadata: any;

  /**
   * Encrypted application-specific properties
   */
  encryptedProps: string;

  /**
   * Unix timestamp when the grant was created
   */
  createdAt: number;

  /**
   * Unix timestamp when the grant expires (if TTL is configured)
   */
  expiresAt?: number;

  /**
   * The hash of the current refresh token associated with this grant
   */
  refreshTokenId?: string;

  /**
   * Wrapped encryption key for the current refresh token
   */
  refreshTokenWrappedKey?: string;

  /**
   * The hash of the previous refresh token associated with this grant
   * This token is still valid until the new token is first used
   */
  previousRefreshTokenId?: string;

  /**
   * Wrapped encryption key for the previous refresh token
   */
  previousRefreshTokenWrappedKey?: string;

  /**
   * The hash of the authorization code associated with this grant
   * Retained after exchange so that a replay of the same code can be
   * verified before any action is taken on the grant. The code is
   * considered already exchanged once authCodeWrappedKey is removed.
   */
  authCodeId?: string;

  /**
   * Wrapped encryption key for the authorization code
   * Present only until the authorization code is exchanged; its absence
   * (with authCodeId still set) marks the code as already used.
   */
  authCodeWrappedKey?: string;

  /**
   * PKCE code challenge for this authorization
   * Only present during the authorization code exchange process
   */
  codeChallenge?: string;

  /**
   * PKCE code challenge method (plain or S256)
   * Only present during the authorization code exchange process
   */
  codeChallengeMethod?: string;

  /**
   * Resource parameter from authorization request (RFC 8707 Section 2.1)
   * Indicates the protected resource(s) for which access is requested
   */
  resource?: string | string[];

  /**
   * The exact redirect URI used in the authorization request that created this grant.
   * Checked against the `redirect_uri` at code exchange. Absent on grants created before
   * this field was introduced.
   */
  redirectUri?: string;
}

/**
 * OAuth 2.0 Token Response
 * The response returned when exchanging authorization codes or refresh tokens
 */
interface TokenResponse {
  access_token: string;
  token_type: 'bearer';
  expires_in: number;
  refresh_token?: string;
  scope: string;
  /**
   * Resource indicator(s) for the issued access token (RFC 8707 Section 2.2)
   * SHOULD be included to indicate the resource server(s) for which the token is valid
   */
  resource: string;
}

/**
 * Shared fields for Token and TokenSummary
 */
export interface TokenBase {
  /**
   * Unique identifier for the token (hash of the actual token)
   */
  id: string;

  /**
   * Identifier of the grant this token is associated with
   */
  grantId: string;

  /**
   * User ID associated with this token
   */
  userId: string;

  /**
   * Unix timestamp when the token was created
   */
  createdAt: number;

  /**
   * Unix timestamp when the token expires
   */
  expiresAt: number;

  /**
   * Intended audience for this token (RFC 7519 Section 4.1.3)
   * Can be a single string or array of strings
   */
  audience?: string | string[];

  /**
   * List of scopes on this token
   */
  scope: string[];
}

/**
 * Token record stored in KV
 * Note: The actual token format is "{userId}:{grantId}:{random-secret}"
 * but we still only store the hash of the full token string.
 * This contains only access tokens; refresh tokens are stored within the grant records.
 */
export interface Token extends TokenBase {
  /**
   * The encryption key for props, wrapped with this token
   */
  wrappedEncryptionKey: string;

  /**
   * Denormalized grant information for faster access
   */
  grant: {
    /**
     * Client this token was issued to: the grant's client, or, for a token from an allowed
     * cross-client token exchange, the client that requested it (RFC 8693).
     */
    clientId: string;

    /**
     * List of scopes that were granted
     */
    scope: string[];

    /**
     * Encrypted application-specific properties
     */
    encryptedProps: string;
  };
}

/**
 * Token record with decrypted properties
 * Derived from Token but with wrappedEncryptionKey removed and encryptedProps replaced with props
 */
export interface TokenSummary<T = any> extends TokenBase {
  /**
   * Denormalized grant information for faster access
   */
  grant: {
    /**
     * Client this token was issued to: the grant's client, or, for a token from an allowed
     * cross-client token exchange, the client that requested it (RFC 8693).
     */
    clientId: string;

    /**
     * List of scopes that were granted
     */
    scope: string[];

    /**
     * Decrypted application-specific properties
     */
    props: T;
  };
}

/**
 * Options for listing operations that support pagination
 */
export interface ListOptions {
  /**
   * Maximum number of items to return (max 1000)
   */
  limit?: number;

  /**
   * Cursor for pagination (from a previous listing operation)
   */
  cursor?: string;
}

/**
 * Result of a listing operation with pagination support
 */
export interface ListResult<T> {
  /**
   * The list of items
   */
  items: T[];

  /**
   * Cursor to get the next page of results, if there are more results
   */
  cursor?: string;
}

/**
 * Options for the purgeExpiredData garbage collection method
 */
export interface PurgeOptions {
  /**
   * Maximum number of KV keys to check per phase (grants and tokens) per invocation.
   * Each phase (grant sweep, token sweep) gets its own budget of this size.
   * Keep this conservative to stay within Cloudflare's 1000 subrequest limit per invocation,
   * since each checked key requires at least one KV read, and orphaned grants trigger
   * additional KV operations via revokeGrant().
   * Defaults to 50.
   */
  batchSize?: number;

  /**
   * Whether to purge orphaned grants whose client no longer exists in KV.
   * Grants for CIMD (Client ID Metadata Document) clients are always skipped
   * since those clients are not stored in KV.
   * Defaults to true.
   */
  purgeOrphanedGrants?: boolean;

  /**
   * Whether to purge expired grants as defense-in-depth for KV TTL.
   * Normally KV auto-deletes expired entries, but this catches any stragglers.
   * Defaults to true.
   */
  purgeExpiredGrants?: boolean;

  /**
   * Whether to purge orphaned tokens whose grant no longer exists.
   * Tokens already auto-expire via KV TTL (default 1 hour), so this is
   * defense-in-depth for partial revokeGrant() failures.
   * Defaults to true.
   */
  purgeOrphanedTokens?: boolean;

  /**
   * Where to resume: the `cursor` from the previous invocation's result. Omit it to start
   * a new sweep. Persist the returned cursor between invocations (for example in KV), or
   * every invocation re-checks the same first `batchSize` records.
   */
  cursor?: string;
}

/**
 * Result of a purgeExpiredData garbage collection invocation
 */
export interface PurgeResult {
  /** Number of grant records checked in this invocation */
  grantsChecked: number;

  /** Number of grant records purged (orphaned or expired) */
  grantsPurged: number;

  /** Number of token records checked in this invocation */
  tokensChecked: number;

  /** Number of token records purged (orphaned) */
  tokensPurged: number;

  /** True once the sweep has covered both key spaces; there is no `cursor` then. */
  done: boolean;
  /** Pass as `PurgeOptions.cursor` to the next invocation to continue this sweep. Absent when `done`. */
  cursor?: string;
}

/**
 * Public representation of a grant, with sensitive data removed
 * Used for list operations where the complete grant data isn't needed
 */
export interface GrantSummary {
  /**
   * Unique identifier for the grant
   */
  id: string;

  /**
   * Client that received this grant
   */
  clientId: string;

  /**
   * User who authorized this grant
   */
  userId: string;

  /**
   * List of scopes that were granted
   */
  scope: string[];

  /**
   * Application-specific metadata associated with this grant
   */
  metadata: any;

  /**
   * Unix timestamp when the grant was created
   */
  createdAt: number;

  /**
   * Unix timestamp when the grant expires (if TTL is configured)
   */
  expiresAt?: number;

  /**
   * The exact redirect URI used in the authorization request that created this grant.
   * Checked against the `redirect_uri` at code exchange. Absent on grants created before
   * this field was introduced.
   */
  redirectUri?: string;
  /** Canonical protected resource, absent only on a pre-resource legacy grant. */
  resource?: string | string[];
}

/**
 * Options for creating an access token
 */
interface CreateAccessTokenOptions {
  /**
   * User ID
   */
  userId: string;

  /**
   * Grant ID
   */
  grantId: string;

  /**
   * Client ID
   */
  clientId: string;

  /**
   * Token scopes
   */
  scope: string[];

  /**
   * Encrypted props for the token
   */
  encryptedProps: string;

  /**
   * Encryption key for the props
   */
  encryptionKey: CryptoKey;

  /**
   * TTL for the access token in seconds
   */
  expiresIn: number;

  /**
   * Canonical audience/resource
   */
  audience: string;

  /**
   * Cloudflare Worker environment variables
   */
  env: ProviderEnv;
}

type InternalOAuthProviderOptions<Env> = Omit<OAuthProviderOptions<Env>, 'resourceMetadata' | 'defaultHandler'> & {
  resourceMetadata?: OAuthProtectedResourceMetadata;
};

interface NormalizedResourceServer<Env> {
  resourceMetadata: OAuthProtectedResourceMetadata;
  resolveExternalToken?: (input: ResolveExternalTokenInput<Env>) => Promise<ResolveExternalTokenResult | null>;
}

interface NormalizedApiRoute<Env> {
  route: string;
  handler: TypedHandler<Env>;
  resourceServer: NormalizedResourceServer<Env>;
}

/**
 * OAuth 2.0 Provider implementation for Cloudflare Workers
 * Implements authorization code flow with support for refresh tokens
 * and dynamic client registration.
 */
export class OAuthProvider<Env = Cloudflare.Env> {
  #impl: OAuthProviderImpl<Env>;

  /**
   * Creates a new OAuth provider instance
   * @param options - Configuration options for the provider
   */
  constructor(options: OAuthProviderOptions<Env>) {
    this.#impl = new OAuthProviderImpl<Env>(options);
  }

  /**
   * Main fetch handler for the Worker
   * Routes requests to the appropriate handler based on the URL
   * @param request - The HTTP request
   * @param env - Cloudflare Worker environment variables
   * @param ctx - Cloudflare Worker execution context
   * @returns A Promise resolving to an HTTP Response
   */
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return this.#impl.fetch(request, env as Env & ProviderEnv, ctx);
  }

  /**
   * Purges expired and orphaned data from the KV namespace.
   * Can be called directly from a scheduled handler without needing a request context.
   *
   * @param env - Cloudflare Worker environment variables (must include OAUTH_KV binding)
   * @param options - Optional configuration for batch size and which purge types to enable
   * @returns Statistics about what was checked and purged
   */
  purgeExpiredData(env: Env, options?: PurgeOptions): Promise<PurgeResult> {
    return this.#impl.createOAuthHelpers(env as Env & ProviderEnv).purgeExpiredData(options);
  }
}

/**
 * The authorization-server role on its own. It serves discovery, token, revocation and
 * registration endpoints from `fetch()`, exposes the interactive authorization flow through
 * `getOAuthApi()`, and validates its access tokens for any declared resource through
 * `validateToken()`. Resources are hosted, in this Worker or another, by
 * `OAuthResourceServer`, whose `validateToken` points back here.
 */
export class OAuthAuthorizationServer<Env = Cloudflare.Env> {
  #impl: OAuthProviderImpl<Env>;

  constructor(options: OAuthAuthorizationServerOptions<Env>) {
    const {
      issuer,
      resources,
      defaultResource,
      legacyGrantResource,
      authorizeEndpoint,
      tokenEndpoint,
      clientRegistrationEndpoint,
      ...commonOptions
    } = options;
    this.#impl = new OAuthProviderImpl<Env>({
      ...commonOptions,
      authorizationServer: {
        issuer,
        resources,
        authorizeEndpoint,
        tokenEndpoint,
        clientRegistrationEndpoint,
        defaultResource,
        legacyGrantResource,
      },
    });
  }

  /**
   * Validate an access token for one declared resource: the token's KV record is loaded, its
   * audience checked against `resource`, and its props decrypted. Resolves `null` for a token
   * that is not valid for that resource, and rejects for a resource this server does not
   * declare.
   *
   * This is what a resource server calls, whether it shares this Worker or reaches it over a
   * Service Binding. For the latter, expose it from a `WorkerEntrypoint`:
   *
   * ```ts
   * export default class AuthServer extends WorkerEntrypoint<Env> {
   *   fetch(request: Request) {
   *     return authorizationServer.fetch(request, this.env, this.ctx);
   *   }
   *   validateToken(resource: string, token: string) {
   *     return authorizationServer.validateToken(resource, token, this.env);
   *   }
   * }
   * ```
   */
  validateToken<T = any>(resource: string, token: string, env: Env): Promise<ValidatedAccessToken<T> | null> {
    return this.#impl.validateAccessToken<T>(token, resource, env as Env & ProviderEnv);
  }

  /** Serve protocol-owned authorization-server endpoints, excluding the application authorization UI. */
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return this.#impl.fetchAuthorizationServer(request, env as Env & ProviderEnv, ctx);
  }

  /** Obtain helpers for scheduled jobs or custom code outside a fetch dispatch. */
  getOAuthApi(env: Env): OAuthHelpers {
    return this.#impl.createOAuthHelpers(env as Env & ProviderEnv);
  }

  purgeExpiredData(env: Env, options?: PurgeOptions): Promise<PurgeResult> {
    return this.#impl.createOAuthHelpers(env as Env & ProviderEnv).purgeExpiredData(options);
  }
}

/**
 * Gets OAuthHelpers for the given environment
 * @param options - Configuration options for the OAuth provider
 * @param env - Cloudflare Worker environment variables
 * @returns An instance of OAuthHelpers
 */
export function getOAuthApi<Env = Cloudflare.Env>(options: OAuthProviderOptions<Env>, env: Env): OAuthHelpers {
  const impl = new OAuthProviderImpl<Env>(options);
  return impl.createOAuthHelpers(env as Env & ProviderEnv);
}

/**
 * Implementation class backing OAuthProvider.
 *
 * We use a PImpl pattern in `OAuthProvider` to make sure we don't inadvertently export any private
 * methods over RPC. Unfortunately, declaring a method "private" in TypeScript is merely a type
 * annotation, and does not actually prevent the method from being called from outside the class,
 * including over RPC.
 */
class OAuthProviderImpl<Env = Cloudflare.Env> {
  /**
   * Configuration options for the provider
   */
  options: InternalOAuthProviderOptions<Env>;

  /** Explicit issuer used by the role-based multi-resource configuration. */
  private readonly explicitIssuer: string | undefined;

  /** Every protected-resource role hosted by this provider. */
  private readonly resourceServers: NormalizedResourceServer<Env>[];
  /** Cookie names for the consent and upstream helpers, from `cookiePrefix`. */
  consentCookies!: consent.ConsentCookies;

  /** Resource chosen when a new authorization request omits RFC 8707 `resource`. */
  private readonly configuredDefaultAuthorizationResource: string | undefined;

  /** Server-controlled migration destination for pre-resource grants. */
  private readonly configuredLegacyGrantResource: string | undefined;

  /**
   * The combined provider's validated `defaultHandler` (an ExportedHandler or WorkerEntrypoint).
   * The split authorization server has none: it answers only its own endpoints.
   */
  private readonly typedDefaultHandler: TypedHandler<Env> | undefined;

  /**
   * Array of tuples of API routes and their validated handlers
   * In the simple case, this will be a single entry with the route and handler from options.apiRoute/apiHandler
   * In the advanced case, this will contain entries from options.apiHandlers
   */
  private typedApiHandlers: NormalizedApiRoute<Env>[];

  /** Capabilities shared by discovery and client metadata validation. */
  readonly serverCapabilities: OAuthServerCapabilities;

  /**
   * Every response built by `createErrorResponse`, whatever status `onError` gave it, so
   * that "the request succeeded" can be read off a response without trusting its status.
   */
  private readonly errorResponses = new WeakSet<Response>();

  /** In-memory cached IdP JWKS fetcher; only constructed when EMA is configured. */
  private readonly jwksProvider: EmaJwksProvider | undefined;

  /** KV-backed best-effort `jti` replay store; only constructed when EMA is configured. */
  private readonly jtiStore: EmaJtiStore | undefined;

  /** `private_key_jwt` verifier for CIMD clients, with its own JWKS cache; only constructed when CIMD is enabled. */
  private readonly clientAssertionVerifier: ClientAssertionVerifier | undefined;

  /** Signing-key resolver for WAG registrations, with its own caches; only constructed when WAG is configured. */
  private readonly wagKeyResolver: WagKeyResolver | undefined;

  /** KV-backed best-effort `jti` replay store for WAGs; only constructed when WAG is configured. */
  private readonly wagJtiStore: EmaJtiStore | undefined;

  /**
   * Creates a new OAuth provider instance
   * @param options - Configuration options for the provider
   */
  constructor(options: OAuthProviderOptions<Env> | InternalOAuthAuthorizationServerOptions<Env>) {
    this.typedApiHandlers = [];
    this.typedDefaultHandler =
      'authorizationServer' in options ? undefined : this.validateHandler(options.defaultHandler, 'defaultHandler');

    const roleBased = 'authorizationServer' in options;
    if (!roleBased && 'resourceMatchOriginOnly' in (options as unknown as Record<string, unknown>)) {
      throw new TypeError(
        'resourceMatchOriginOnly was removed in 1.0. Configure resourceMetadata.resource; audiences are compared exactly against that canonical resource. See the migration guide.'
      );
    }
    let normalizedOptions: InternalOAuthProviderOptions<Env>;
    let configuredResourceServers: Array<{
      resourceMetadata: OAuthProtectedResourceMetadata;
      resolveExternalToken?: OAuthProviderOptions<Env>['resolveExternalToken'];
    }>;

    if (roleBased) {
      const { authorizationServer, ...commonOptions } = options;
      this.validateAuthorizationServerIssuer(authorizationServer.issuer);
      this.explicitIssuer = authorizationServer.issuer;
      // Defaults live under the issuer, so tenants with path issuers on one origin don't collide.
      const issuerBase = authorizationServer.issuer.replace(/\/+$/, '');
      normalizedOptions = {
        ...(commonOptions as Omit<InternalOAuthProviderOptions<Env>, 'authorizeEndpoint' | 'tokenEndpoint'>),
        authorizeEndpoint: authorizationServer.authorizeEndpoint ?? `${issuerBase}${DEFAULT_AUTHORIZE_PATH}`,
        tokenEndpoint: authorizationServer.tokenEndpoint ?? `${issuerBase}${DEFAULT_TOKEN_PATH}`,
        clientRegistrationEndpoint: authorizationServer.clientRegistrationEndpoint,
      };
      const declared = authorizationServer.resources;
      if (!Array.isArray(declared) || declared.length === 0 || declared.some((value) => typeof value !== 'string')) {
        throw new TypeError('resources must list at least one canonical protected resource identifier');
      }
      const duplicate = declared.find((resource, index) =>
        declared.slice(0, index).some((earlier) => isExactResource(earlier, resource))
      );
      if (duplicate !== undefined) {
        throw new TypeError(`resources must be unique; duplicate ${duplicate}`);
      }
      configuredResourceServers = declared.map((resource) => ({ resourceMetadata: { resource } }));
    } else {
      this.explicitIssuer = undefined;
      normalizedOptions = options;
      configuredResourceServers = [
        {
          // One internal shape: requiredScopes, or the deprecated field it replaces, as scopes_supported.
          resourceMetadata: withRequiredScopes(options.resourceMetadata, options.requiredScopes),
          resolveExternalToken: options.resolveExternalToken,
        },
      ];
    }

    this.options = {
      accessTokenTTL: DEFAULT_ACCESS_TOKEN_TTL,
      refreshTokenTTL: DEFAULT_REFRESH_TOKEN_TTL,
      clientRegistrationTTL: DEFAULT_CLIENT_REGISTRATION_TTL,
      onError: ({ status, code, description }) =>
        console.warn(`OAuth error response: ${status} ${code} - ${description}`),
      ...normalizedOptions,
    };

    this.validateEndpoint(this.options.authorizeEndpoint, 'authorizeEndpoint');
    this.validateEndpoint(this.options.tokenEndpoint, 'tokenEndpoint');
    this.consentCookies = consent.consentCookies(this.options.cookiePrefix);
    if (this.options.clientRegistrationEndpoint) {
      this.validateEndpoint(this.options.clientRegistrationEndpoint, 'clientRegistrationEndpoint');
    }
    if (roleBased) {
      this.validateAuthorizationServerRouteIsolation();
    }

    this.resourceServers = configuredResourceServers.map(({ resourceMetadata, resolveExternalToken }) => {
      const metadata = this.snapshotResourceMetadata(resourceMetadata);
      this.validateResourceMetadataOptions(metadata);
      return {
        resourceMetadata: metadata,
        resolveExternalToken,
      };
    });
    for (const [index, server] of this.resourceServers.entries()) {
      const duplicate = this.resourceServers
        .slice(0, index)
        .some((other) => isExactResource(other.resourceMetadata.resource, server.resourceMetadata.resource));
      if (duplicate) {
        throw new TypeError(`resources must be unique; duplicate ${server.resourceMetadata.resource}`);
      }
    }

    if (!roleBased) {
      const legacyOptions = options as OAuthProviderOptions<Env>;
      const hasSingleHandlerConfig = !!(legacyOptions.apiRoute && legacyOptions.apiHandler);
      const hasMultiHandlerConfig = !!legacyOptions.apiHandlers;

      if (hasSingleHandlerConfig && hasMultiHandlerConfig) {
        throw new TypeError(
          'Cannot use both apiRoute/apiHandler and apiHandlers. ' +
            'Use either apiRoute + apiHandler OR apiHandlers, not both.'
        );
      }
      if (!hasSingleHandlerConfig && !hasMultiHandlerConfig) {
        throw new TypeError(
          'Must provide either apiRoute + apiHandler OR apiHandlers. No API route configuration provided.'
        );
      }

      const resourceServer = this.resourceServers[0];
      if (hasSingleHandlerConfig) {
        const handler = this.validateHandler(legacyOptions.apiHandler!, 'apiHandler');
        const routes = Array.isArray(legacyOptions.apiRoute) ? legacyOptions.apiRoute : [legacyOptions.apiRoute!];
        routes.forEach((route, index) => {
          this.validateEndpoint(route, Array.isArray(legacyOptions.apiRoute) ? `apiRoute[${index}]` : 'apiRoute');
          this.typedApiHandlers.push({ route, handler, resourceServer });
        });
      } else {
        for (const [route, rawHandler] of Object.entries(legacyOptions.apiHandlers!)) {
          this.validateEndpoint(route, `apiHandlers key: ${route}`);
          const handler = this.validateHandler(rawHandler, `apiHandlers[${route}]`);
          this.typedApiHandlers.push({ route, handler, resourceServer });
        }
      }
      for (const { route } of this.typedApiHandlers) {
        this.assertRouteCoveredByResource(route, resourceServer.resourceMetadata.resource);
      }
    }

    const resources = this.resourceServers.map((server) => server.resourceMetadata.resource);
    const soleResource = resources.length === 1 ? resources[0] : undefined;
    const authorizationServer = roleBased ? options.authorizationServer : undefined;
    this.configuredDefaultAuthorizationResource = authorizationServer?.defaultResource ?? soleResource;
    this.configuredLegacyGrantResource = authorizationServer?.legacyGrantResource ?? soleResource;
    if (roleBased) {
      // The registry is complete, so a misspelled policy value fails here rather than
      // on the first authorization or refresh request.
      this.getDefaultAuthorizationResource();
      this.getLegacyGrantResource();
    }

    // Cloudflare KV rejects token writes whose expiration is less than 60 seconds in the
    // future, so an access token TTL below that would make every token issuance fail with
    // an opaque KV 400 at runtime. Reject it at construction with a clear, actionable error.
    if (!isValidAccessTokenTTL(this.options.accessTokenTTL!)) {
      throw new TypeError(
        `accessTokenTTL must be an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
    if (this.options.refreshTokenIdleTTL !== undefined && !isValidAccessTokenTTL(this.options.refreshTokenIdleTTL)) {
      throw new TypeError(
        `refreshTokenIdleTTL must be an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
    if ((this.options as { allowPlainPKCE?: unknown }).allowPlainPKCE) {
      throw new TypeError('allowPlainPKCE has been removed: MCP and OAuth 2.1 clients use S256 PKCE.');
    }
    // Removed in 1.2: OAuth 2.1 dropped the implicit grant and MCP requires the code flow with PKCE.
    // Say so rather than silently ignoring it, which would look like implicit clients broke at random.
    if ((this.options as { allowImplicitFlow?: unknown }).allowImplicitFlow) {
      throw new TypeError(
        'allowImplicitFlow has been removed: OAuth 2.1 and MCP use the authorization code flow with PKCE.'
      );
    }
    // The same KV floor applies to the grant a code exchange writes and to a DCR client record.
    if (this.options.refreshTokenTTL !== undefined && !isValidRefreshTokenTTL(this.options.refreshTokenTTL)) {
      throw new TypeError(
        `refreshTokenTTL must be 0 (no refresh tokens), undefined (no expiry), or an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
    if (
      this.options.clientRegistrationTTL !== undefined &&
      !isValidAccessTokenTTL(this.options.clientRegistrationTTL)
    ) {
      throw new TypeError(
        `clientRegistrationTTL must be undefined (no expiry) or an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
    const cimdFallback = this.options.clientIdMetadataDocumentFallback;
    const cimdFallbackOptions = typeof cimdFallback === 'object' ? cimdFallback : {};
    if (cimdFallbackOptions.maxAgeSeconds !== undefined && !isValidAccessTokenTTL(cimdFallbackOptions.maxAgeSeconds)) {
      throw new TypeError(
        `clientIdMetadataDocumentFallback.maxAgeSeconds must be an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
    if (cimdFallbackOptions.eligible !== undefined && typeof cimdFallbackOptions.eligible !== 'function') {
      throw new TypeError('clientIdMetadataDocumentFallback.eligible must be a function');
    }

    this.serverCapabilities = buildOAuthServerCapabilities({
      allowTokenExchangeGrant: !!this.options.allowTokenExchangeGrant,
      enterpriseManagedAuthorization: !!this.options.enterpriseManagedAuthorization,
      workloadAuthorizationGrant: !!this.options.workloadAuthorizationGrant,
      allowPrivateUseRedirectUris: this.options.allowPrivateUseRedirectUris === true,
    });
    validateAuthorizationServerScopes(this.options.scopesSupported);
    this.validateEmaOptions(this.options.enterpriseManagedAuthorization);
    this.validateWagOptions(this.options.workloadAuthorizationGrant);

    if (this.options.enterpriseManagedAuthorization) {
      this.jwksProvider = createDefaultJwksProvider({
        cacheTtlSeconds: this.options.enterpriseManagedAuthorization.jwksCacheTtlSeconds,
        maxEntries: EMA_JWKS_CACHE_MAX_ENTRIES,
      });
      const replayStore = this.options.enterpriseManagedAuthorization.replayStore;
      this.jtiStore = replayStore
        ? {
            async markUsed({ issuer, jti, exp, env }) {
              // Anything but an explicit `true` counts as a replay, so a store that returns
              // nothing fails closed.
              const firstUse = await replayStore.markUsed({ issuer, jti, expiresAt: exp, env: env as Env });
              return firstUse === true ? ok(undefined) : err({ reason: 'replayed', jti });
            },
          }
        : createKvJtiStore();
    }
    if (this.options.clientIdMetadataDocumentEnabled) {
      this.clientAssertionVerifier = createClientAssertionVerifier();
    }
    if (this.options.workloadAuthorizationGrant) {
      this.wagKeyResolver = createWagKeyResolver({
        cacheTtlSeconds: this.options.workloadAuthorizationGrant.jwksCacheTtlSeconds,
      });
      this.wagJtiStore = createKvJtiStore(WAG_JTI_KV_PREFIX);
    }
  }

  /**
   * Validates that an endpoint is either an absolute path or a full URL
   * @param endpoint - The endpoint to validate
   * @param name - The name of the endpoint property for error messages
   * @throws TypeError if the endpoint is invalid
   */
  private validateEndpoint(endpoint: string, name: string): void {
    if (this.isPath(endpoint)) {
      // It should be an absolute path starting with /
      if (!endpoint.startsWith('/')) {
        throw new TypeError(`${name} path must be an absolute path starting with /`);
      }
      if (this.explicitIssuer && new URL(endpoint, new URL(this.explicitIssuer).origin).hash) {
        throw new TypeError(`${name} must not contain a fragment`);
      }
    } else {
      // It should be a valid URL
      let parsed: URL;
      try {
        parsed = new URL(endpoint);
      } catch (e) {
        throw new TypeError(`${name} must be either an absolute path starting with / or a valid URL`);
      }
      if (
        this.explicitIssuer &&
        (!hasAcceptedCanonicalScheme(parsed) || parsed.username || parsed.password || parsed.hash)
      ) {
        throw new TypeError(
          `${name} must be an absolute HTTPS URL without userinfo or a fragment (http is accepted only on a loopback host)`
        );
      }
    }
  }

  /** Validate the explicit issuer used to host-gate the role-based AS. */
  private validateAuthorizationServerIssuer(issuer: string): void {
    let parsed: URL;
    try {
      parsed = new URL(issuer);
    } catch {
      throw new TypeError('authorizationServer.issuer must be a canonical absolute HTTPS URL');
    }
    if (
      !validateResourceUri(issuer) ||
      !hasAcceptedCanonicalScheme(parsed) ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash ||
      foldResourceSchemeAndHost(issuer) !== issuer ||
      (parsed.href !== issuer && parsed.origin !== issuer)
    ) {
      throw new TypeError(
        'authorizationServer.issuer must be a canonical absolute HTTPS URL (http is accepted only on a loopback host)'
      );
    }
  }

  /**
   * Reject an endpoint another would claim, so it could never be reached. fetch() tries metadata,
   * then token, then registration; the application routes the authorization endpoint. Each check
   * asks the predicate fetch() dispatches on, so it agrees with routing (metadata ignores the
   * query, for one).
   */
  private validateAuthorizationServerRouteIsolation(): void {
    const issuerUrl = new URL(this.explicitIssuer!);
    const tokenUrl = new URL(this.getFullEndpointUrl(this.options.tokenEndpoint, issuerUrl));

    if (this.isAuthorizationServerMetadataRequest(tokenUrl)) {
      throw new TypeError('tokenEndpoint must not collide with the authorization server metadata endpoint');
    }

    const authorizeUrl = new URL(this.getFullEndpointUrl(this.options.authorizeEndpoint, issuerUrl));
    if (this.isAuthorizationServerMetadataRequest(authorizeUrl)) {
      throw new TypeError('authorizeEndpoint must not collide with the authorization server metadata endpoint');
    }
    if (this.isTokenEndpoint(authorizeUrl)) {
      throw new TypeError('authorizeEndpoint must not collide with tokenEndpoint');
    }

    if (!this.options.clientRegistrationEndpoint) return;
    if (this.isClientRegistrationEndpoint(authorizeUrl)) {
      throw new TypeError('authorizeEndpoint must not collide with clientRegistrationEndpoint');
    }
    const registrationUrl = new URL(this.getFullEndpointUrl(this.options.clientRegistrationEndpoint, issuerUrl));
    if (this.isTokenEndpoint(registrationUrl)) {
      throw new TypeError('clientRegistrationEndpoint must not collide with tokenEndpoint');
    }
    if (this.isAuthorizationServerMetadataRequest(registrationUrl)) {
      throw new TypeError(
        'clientRegistrationEndpoint must not collide with the authorization server metadata endpoint'
      );
    }
  }

  /**
   * A protected route must be the canonical resource path or a path-boundary descendant of
   * it. Anything else can never validate a token, because every token is bound to the
   * canonical resource, so it would be a permanently 401 zone.
   */
  private assertRouteCoveredByResource(route: string, resource: string): void {
    const resourceUrl = new URL(resource);
    let routePath: string;
    if (this.isPath(route)) {
      routePath = route.split('?')[0];
    } else {
      const routeUrl = new URL(route);
      if (routeUrl.origin !== resourceUrl.origin) {
        throw new TypeError(
          `API route ${route} is not covered by resourceMetadata.resource ${resource}. An absolute protected route must be on the resource's origin.`
        );
      }
      // A route whose static query names another value for one of the resource's own
      // parameters can only ever receive requests for a different resource.
      for (const [name, value] of resourceUrl.searchParams) {
        const routeValues = routeUrl.searchParams.getAll(name);
        if (routeValues.length > 0 && !routeValues.includes(value)) {
          throw new TypeError(
            `API route ${route} is not covered by resourceMetadata.resource ${resource}. An absolute protected route must carry the resource's query parameters.`
          );
        }
      }
      routePath = routeUrl.pathname;
    }
    if (isPathDescendant(routePath, resourceUrl.pathname)) return;
    throw new TypeError(
      `API route ${route} is not covered by resourceMetadata.resource ${resource}. Protected routes must be the canonical resource path or a descendant of it; use ${resourceUrl.origin} as the resource to cover every path on that origin.`
    );
  }

  /** Resolve a configured policy value to the registry's canonical spelling. */
  private resolveConfiguredResourceDefault(resource: string | undefined, name: string): string | undefined {
    if (resource === undefined) return undefined;
    const configured = this.findConfiguredResource(resource);
    if (!configured) {
      throw new TypeError(`${name} must name one of the configured protected resources`);
    }
    return configured;
  }

  private getDefaultAuthorizationResource(): string | undefined {
    const sole = this.resourceServers.length === 1 ? this.resourceServers[0].resourceMetadata.resource : undefined;
    return this.resolveConfiguredResourceDefault(
      this.configuredDefaultAuthorizationResource ?? sole,
      'defaultResource'
    );
  }

  private getLegacyGrantResource(): string | undefined {
    const sole = this.resourceServers.length === 1 ? this.resourceServers[0].resourceMetadata.resource : undefined;
    return this.resolveConfiguredResourceDefault(this.configuredLegacyGrantResource ?? sole, 'legacyGrantResource');
  }

  /**
   * The audience a stored access token is treated as bound to.
   *
   * A token issued before resource binding has no stored audience. It keeps
   * working at the server-selected migration resource (the sole resource, or
   * `legacyGrantResource` in a multi-resource deployment) until it expires;
   * refresh binds its grant and returns a bound replacement. The client never
   * chooses this destination. Without a migration resource the token is
   * treated as unbound and rejected.
   *
   * The destination is deployment policy, not an issuance-time claim: changing
   * `legacyGrantResource` re-targets every surviving unbound token and grant.
   * Keep it fixed for the length of the migration window.
   */
  private resolveStoredTokenAudience(audience: string | string[] | undefined): string | string[] | undefined {
    return audience === undefined ? this.getLegacyGrantResource() : audience;
  }

  /**
   * Validates that a handler is either an ExportedHandler or a class extending WorkerEntrypoint
   * @param handler - The handler to validate
   * @param name - The name of the handler property for error messages
   * @returns The type of the handler (EXPORTED_HANDLER or WORKER_ENTRYPOINT)
   * @throws TypeError if the handler is invalid
   */
  private validateHandler(handler: any, name: string): TypedHandler<Env> {
    if (typeof handler === 'object' && handler !== null && typeof handler.fetch === 'function') {
      // It's an ExportedHandler object
      return { type: HandlerType.EXPORTED_HANDLER, handler };
    }

    // Check if it's a class constructor extending WorkerEntrypoint
    if (typeof handler === 'function' && handler.prototype instanceof WorkerEntrypoint) {
      return { type: HandlerType.WORKER_ENTRYPOINT, handler };
    }

    throw new TypeError(
      `${name} must be either an ExportedHandler object with a fetch method or a class extending WorkerEntrypoint`
    );
  }

  /** Snapshot caller-owned metadata so later mutation cannot change routing or policy. */
  private snapshotResourceMetadata(metadata: OAuthProtectedResourceMetadata): OAuthProtectedResourceMetadata {
    return {
      ...metadata,
      ...(metadata?.authorization_servers ? { authorization_servers: [...metadata.authorization_servers] } : {}),
      ...(metadata?.scopes_supported ? { scopes_supported: [...metadata.scopes_supported] } : {}),
      ...(metadata?.bearer_methods_supported
        ? { bearer_methods_supported: [...metadata.bearer_methods_supported] }
        : {}),
    };
  }

  /** Validate configured RFC 9728 protected resource metadata. */
  private validateResourceMetadataOptions(options: OAuthProtectedResourceMetadata): void {
    if (!options || !validateResourceUri(options.resource) || !hasAcceptedCanonicalScheme(new URL(options.resource))) {
      throw new TypeError(
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment (http is accepted only on a loopback host)'
      );
    }
    if (foldResourceSchemeAndHost(options.resource) !== options.resource) {
      throw new TypeError('resourceMetadata.resource must use a lowercase scheme and lowercase host');
    }
    const parsedResource = new URL(options.resource);
    if (
      parsedResource.username ||
      parsedResource.password ||
      (parsedResource.href !== options.resource && parsedResource.origin !== options.resource)
    ) {
      throw new TypeError(
        'resourceMetadata.resource must use canonical URL serialization without userinfo, a default port, or dot segments'
      );
    }
    // The metadata namespace is dispatched to discovery before any protected route, so a
    // resource inside it could never receive a request.
    if (
      parsedResource.pathname === PROTECTED_RESOURCE_WELL_KNOWN_PREFIX ||
      parsedResource.pathname.startsWith(`${PROTECTED_RESOURCE_WELL_KNOWN_PREFIX}/`)
    ) {
      throw new TypeError(
        `resourceMetadata.resource must not be inside the ${PROTECTED_RESOURCE_WELL_KNOWN_PREFIX} namespace`
      );
    }

    if (options.authorization_servers !== undefined) {
      if (options.authorization_servers.length === 0) {
        throw new TypeError('resourceMetadata.authorization_servers must contain at least one issuer');
      }
      for (const issuer of options.authorization_servers) {
        let parsed: URL;
        try {
          parsed = new URL(issuer);
        } catch {
          throw new TypeError('resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs');
        }
        if (
          !validateResourceUri(issuer) ||
          !hasAcceptedCanonicalScheme(parsed) ||
          parsed.username ||
          parsed.password ||
          foldResourceSchemeAndHost(issuer) !== issuer ||
          (parsed.href !== issuer && parsed.origin !== issuer) ||
          issuer.includes('?') ||
          issuer.includes('#')
        ) {
          throw new TypeError(
            'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs (http is accepted only on a loopback host)'
          );
        }
      }
    }

    if (options.scopes_supported?.some((scope) => !isValidOAuthScopeToken(scope))) {
      throw new TypeError(
        'requiredScopes (or the deprecated resourceMetadata.scopes_supported) must contain valid OAuth scope tokens'
      );
    }

    if (options.bearer_methods_supported?.some((method) => method !== 'header')) {
      throw new TypeError("resourceMetadata.bearer_methods_supported only supports 'header'");
    }
  }

  /**
   * Validates MCP Enterprise-Managed Authorization configuration at construction time.
   *
   * Presence of `enterpriseManagedAuthorization` on options enables the feature —
   * there is no separate `enabled` flag (which would silently disable EMA when
   * forgotten). Configuration is checked structurally; runtime concerns
   * (JWKS reachability etc.) are checked when assertions arrive.
   */
  private validateEmaOptions(options: EmaOptions<Env> | undefined): void {
    if (!options) {
      return;
    }

    if (typeof options.trustedIssuers !== 'function') {
      throw new TypeError(
        'enterpriseManagedAuthorization.trustedIssuers must be a resolver function: (input) => EmaTrustedIssuer | null'
      );
    }

    if (typeof options.mapClaims !== 'function') {
      throw new TypeError('enterpriseManagedAuthorization.mapClaims must be a function');
    }

    if (options.onTokenIssued !== undefined && typeof options.onTokenIssued !== 'function') {
      throw new TypeError('enterpriseManagedAuthorization.onTokenIssued must be a function');
    }

    if (
      options.replayStore !== undefined &&
      (typeof options.replayStore !== 'object' ||
        options.replayStore === null ||
        typeof options.replayStore.markUsed !== 'function')
    ) {
      throw new TypeError('enterpriseManagedAuthorization.replayStore must be an object with a markUsed function');
    }

    if (options.jwksCacheTtlSeconds !== undefined && options.jwksCacheTtlSeconds <= 0) {
      throw new TypeError('enterpriseManagedAuthorization.jwksCacheTtlSeconds must be greater than 0');
    }
    if (options.clockSkewSeconds !== undefined && options.clockSkewSeconds < 0) {
      throw new TypeError('enterpriseManagedAuthorization.clockSkewSeconds must be non-negative');
    }
    if (options.maxAssertionLifetimeSeconds !== undefined && options.maxAssertionLifetimeSeconds <= 0) {
      throw new TypeError('enterpriseManagedAuthorization.maxAssertionLifetimeSeconds must be greater than 0');
    }
  }

  /**
   * Validates Workload Authorization Grant configuration at construction time. As for EMA,
   * presence of the option enables the grant; runtime concerns (key reachability, registration
   * shape) are checked when grants arrive.
   */
  private validateWagOptions(options: WagOptions<Env> | undefined): void {
    if (!options) {
      return;
    }
    if (typeof options.trustedIssuers !== 'function') {
      throw new TypeError(
        'workloadAuthorizationGrant.trustedIssuers must be a resolver function: (input) => WagRegistration[] | null'
      );
    }
    if (typeof options.mapClaims !== 'function') {
      throw new TypeError('workloadAuthorizationGrant.mapClaims must be a function');
    }
    if (options.jwksCacheTtlSeconds !== undefined && options.jwksCacheTtlSeconds <= 0) {
      throw new TypeError('workloadAuthorizationGrant.jwksCacheTtlSeconds must be greater than 0');
    }
    if (options.clockSkewSeconds !== undefined && options.clockSkewSeconds < 0) {
      throw new TypeError('workloadAuthorizationGrant.clockSkewSeconds must be non-negative');
    }
    if (options.maxAssertionLifetimeSeconds !== undefined && options.maxAssertionLifetimeSeconds <= 0) {
      throw new TypeError('workloadAuthorizationGrant.maxAssertionLifetimeSeconds must be greater than 0');
    }
    if (options.accessTokenTTL !== undefined && !isValidAccessTokenTTL(options.accessTokenTTL)) {
      throw new TypeError(
        `workloadAuthorizationGrant.accessTokenTTL must be an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds (Cloudflare KV's minimum expiration window).`
      );
    }
  }

  /**
   * Main fetch handler for the Worker
   * Routes requests to the appropriate handler based on the URL
   * @param request - The HTTP request
   * @param env - Cloudflare Worker environment variables
   * @param ctx - Cloudflare Worker execution context
   * @returns A Promise resolving to an HTTP Response
   */
  async fetch(request: Request, env: Env & ProviderEnv, ctx: ExecutionContext): Promise<Response> {
    return this.fetchForRoles(request, env, ctx, 'combined');
  }

  async fetchAuthorizationServer(request: Request, env: Env & ProviderEnv, ctx: ExecutionContext): Promise<Response> {
    return this.fetchForRoles(request, env, ctx, 'authorization-server');
  }

  private async fetchForRoles(
    request: Request,
    env: Env & ProviderEnv,
    ctx: ExecutionContext,
    role: 'combined' | 'authorization-server'
  ): Promise<Response> {
    const url = new URL(request.url);

    const servesProtectedResources = role === 'combined';
    const metadataResourceServer = servesProtectedResources ? this.findResourceServerForMetadataUrl(url) : undefined;
    const apiRoute = servesProtectedResources ? this.findApiRouteForUrl(url) : undefined;

    // Special handling for OPTIONS requests (CORS preflight)
    if (request.method === 'OPTIONS') {
      // For API routes and OAuth endpoints, respond with CORS headers
      if (
        apiRoute !== undefined ||
        this.isAuthorizationServerMetadataRequest(url) ||
        (servesProtectedResources && this.isProtectedResourceMetadataPath(url)) ||
        this.isTokenEndpoint(url) ||
        (this.options.clientRegistrationEndpoint && this.isClientRegistrationEndpoint(url))
      ) {
        // Create an empty 204 No Content response with CORS headers
        return withCorsHeaders(
          new Response(null, {
            status: 204,
            headers: { 'Content-Length': '0' },
          }),
          request
        );
      }

      // For other routes, pass through to the default handler
    }

    // Handle .well-known/oauth-authorization-server
    if (this.isAuthorizationServerMetadataRequest(url)) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return withCorsHeaders(
          new Response(null, {
            status: 405,
            headers: { Allow: 'GET, HEAD, OPTIONS' },
          }),
          request
        );
      }
      const response = await this.handleMetadataDiscovery(url);
      return withCorsHeaders(withoutBodyForHead(request, response), request);
    }

    // Handle .well-known/oauth-protected-resource (RFC 9728). A document at
    // any alias would identify a different resource than the URL used to fetch
    // it, so reserve the namespace and return 404 for noncanonical variants.
    if (servesProtectedResources && this.isProtectedResourceMetadataPath(url)) {
      if (!metadataResourceServer) {
        return withCorsHeaders(new Response(null, { status: 404 }), request);
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return withCorsHeaders(
          new Response(null, {
            status: 405,
            headers: { Allow: 'GET, HEAD, OPTIONS' },
          }),
          request
        );
      }
      const response = this.handleProtectedResourceMetadata(url, metadataResourceServer);
      return withCorsHeaders(withoutBodyForHead(request, response), request);
    }

    // Handle token endpoint (including revocation)
    if (this.isTokenEndpoint(url)) {
      const parsed = await this.parseTokenEndpointRequest(request, env);

      // If parsing failed, return the error response
      if (parsed instanceof Response) {
        return withCorsHeaders(parsed, request);
      }

      if (parsed.clientInfo === null) {
        return withCorsHeaders(await this.handleClientlessTokenRequest(parsed.body, env, url, request), request);
      }

      let response: Response;
      if (parsed.isRevocationRequest) {
        response = await this.revokeToken(parsed.body, parsed.clientInfo, env);
      } else {
        response = await this.handleTokenRequest(
          parsed.body,
          parsed.clientInfo,
          parsed.clientAuthMethod,
          env,
          url,
          request
        );
      }
      // A successful, client-authenticated request is proof the registration is in use. An
      // error is recognised by construction, not by status, because `onError` may restyle it.
      if (response.ok && !this.errorResponses.has(response)) {
        await this.renewClientRegistrationIfDue(env, parsed.clientInfo, Math.floor(Date.now() / 1000));
      }

      return withCorsHeaders(response, request);
    }

    // Handle client registration endpoint
    if (this.options.clientRegistrationEndpoint && this.isClientRegistrationEndpoint(url)) {
      const response = await this.handleClientRegistration(request, env);
      return withCorsHeaders(response, request);
    }

    // Check if it's an API request
    if (apiRoute) {
      const response = await this.handleApiRequest(request, env, ctx, apiRoute);
      return withCorsHeaders(response, request);
    }

    // Only the combined provider has application routes. The split server answers its own
    // endpoints and nothing else, and leaves the caller's env untouched.
    const defaultHandler = this.typedDefaultHandler;
    if (!defaultHandler) return new Response(null, { status: 404 });

    // Inject OAuth helpers into env if not already present
    if (!(env as Record<string, unknown>).OAUTH_PROVIDER) {
      (env as Record<string, unknown>).OAUTH_PROVIDER = this.createOAuthHelpers(env);
    }

    // Call the default handler based on its type
    // Note: We don't add CORS headers to default handler responses
    if (defaultHandler.type === HandlerType.EXPORTED_HANDLER) {
      return defaultHandler.handler.fetch(request as Parameters<ExportedHandlerWithFetch<Env>['fetch']>[0], env, ctx);
    }

    const handler = new defaultHandler.handler(ctx, env);
    return handler.fetch(request);
  }

  /**
   * Decodes a token and returns token data with decrypted props
   * @param token - The granted token
   * @param env - Cloudflare Worker environment variables
   * @returns Promise resolving to token data with decrypted props, or null if token is invalid
   */
  async unwrapToken<T = any>(token: string, env: Env & ProviderEnv): Promise<TokenSummary<T> | null> {
    const parts = token.split(':');
    const isPossiblyInternalFormat = parts.length === 3;

    if (!isPossiblyInternalFormat) {
      return null;
    }

    // Retrieve the token from KV
    const [userId, grantId] = parts;
    const id = await generateTokenId(token);
    const tokenData: Token | null = await env.OAUTH_KV.get(`token:${userId}:${grantId}:${id}`, { type: 'json' });

    // Return null if missing or expired
    if (!tokenData) {
      return null;
    }
    const now = Math.floor(Date.now() / 1e3);
    if (tokenData.expiresAt < now) {
      return null;
    }

    // Decrypt the props
    const encryptionKey = await unwrapKeyWithToken(token, tokenData.wrappedEncryptionKey);
    const decryptedProps = await decryptProps(encryptionKey, tokenData.grant.encryptedProps);

    // Return the token data with decrypted instead of encrypted props
    const { grant } = tokenData;
    return {
      id: tokenData.id,
      grantId: tokenData.grantId,
      userId: tokenData.userId,
      createdAt: tokenData.createdAt,
      expiresAt: tokenData.expiresAt,
      audience: tokenData.audience,
      scope: tokenData.scope || grant.scope, // Use token scope if available, fallback to grant scope for backward compatibility
      grant: {
        clientId: grant.clientId,
        scope: grant.scope,
        props: decryptedProps as T,
      },
    };
  }

  async validateAccessToken<T = any>(
    token: string,
    resource: string,
    env: Env & ProviderEnv
  ): Promise<ValidatedAccessToken<T> | null> {
    const configuredResource = this.findConfiguredResource(resource);
    if (!configuredResource) {
      throw new TypeError('resource must name one registered protected resource');
    }
    const summary = await this.unwrapToken<T>(token, env);
    if (!summary || !isExactResource(this.resolveStoredTokenAudience(summary.audience), configuredResource))
      return null;
    return {
      props: summary.grant.props,
      audience: configuredResource,
      expiresAt: summary.expiresAt,
      scope: summary.scope,
      userId: summary.userId,
      clientId: summary.grant.clientId,
    };
  }

  /**
   * Determines if an endpoint configuration is a path or a full URL
   * @param endpoint - The endpoint configuration
   * @returns True if the endpoint is a path (starts with /), false if it's a full URL
   */
  private isPath(endpoint: string): boolean {
    return endpoint.startsWith('/');
  }

  /**
   * Matches a URL against an endpoint pattern that can be a full URL or just a path
   * @param url - The URL to check
   * @param endpoint - The endpoint pattern (full URL or path)
   * @returns True if the URL matches the endpoint pattern
   */
  private matchEndpoint(url: URL, endpoint: string, allowAdditionalQuery = false): boolean {
    if (!this.explicitIssuer) {
      // The combined OAuthProvider keeps its 0.x matching: a path matches on pathname
      // only, a full URL on hostname and pathname, and the query is ignored either way.
      // The role-based shape resolves paths against its explicit issuer and host-gates them.
      if (this.isPath(endpoint)) return url.pathname === endpoint;
      const legacyEndpoint = new URL(endpoint);
      return url.hostname === legacyEndpoint.hostname && url.pathname === legacyEndpoint.pathname;
    }
    const endpointUrl = new URL(this.getFullEndpointUrl(endpoint, url));
    if (url.origin !== endpointUrl.origin || url.pathname !== endpointUrl.pathname) return false;

    const unmatchedActualQuery = [...url.searchParams.entries()];
    const configuredQueryNames = new Set<string>();
    for (const [name, value] of endpointUrl.searchParams) {
      configuredQueryNames.add(name);
      const match = unmatchedActualQuery.findIndex(([actualName, actualValue]) => {
        return actualName === name && actualValue === value;
      });
      if (match === -1) return false;
      unmatchedActualQuery.splice(match, 1);
    }
    if (!allowAdditionalQuery) return unmatchedActualQuery.length === 0;

    // OAuth parameters may be appended to an authorization endpoint's static
    // query, but a second value for a configured key could change what
    // application code sees through URLSearchParams.get().
    return unmatchedActualQuery.every(([name]) => !configuredQueryNames.has(name));
  }

  /**
   * Checks if a URL matches the configured token endpoint
   * @param url - The URL to check
   * @returns True if the URL matches the token endpoint
   */
  private isTokenEndpoint(url: URL): boolean {
    // RFC 6749 §3.2 lets the endpoint URI carry a static query; a client may add its own.
    return this.matchEndpoint(url, this.options.tokenEndpoint, true);
  }

  isAuthorizationEndpointRequest(url: URL): boolean {
    // The endpoint's configured query is retained while OAuth request
    // parameters are added by the client.
    return this.matchEndpoint(url, this.options.authorizeEndpoint, true);
  }

  /**
   * Checks if a URL matches the configured client registration endpoint
   * @param url - The URL to check
   * @returns True if the URL matches the client registration endpoint
   */
  private isClientRegistrationEndpoint(url: URL): boolean {
    if (!this.options.clientRegistrationEndpoint) return false;
    return this.matchEndpoint(url, this.options.clientRegistrationEndpoint, true);
  }

  /**
   * Checks if a URL is a request for OAuth Protected Resource Metadata (RFC 9728).
   * Only the well-known URL constructed from the configured canonical resource
   * may return its document; aliases would violate RFC 9728 §3.3.
   */
  private findResourceServerForMetadataUrl(url: URL): NormalizedResourceServer<Env> | undefined {
    return this.resourceServers.find((server) => {
      // RFC 9728 §3 fixes the origin and path; a cache-busting query must not hide the
      // document, while a resource's own query parameters must still be present.
      const expected = new URL(this.getConfiguredResourceMetadataUrl(server.resourceMetadata.resource));
      return (
        url.origin === expected.origin &&
        url.pathname === expected.pathname &&
        requestCarriesResourceQuery(url, expected)
      );
    });
  }

  /** Exact RFC 8414 discovery location for the configured issuer. */
  private getAuthorizationServerMetadataUrl(requestUrl: URL): string {
    if (!this.explicitIssuer) return `${requestUrl.origin}/.well-known/oauth-authorization-server`;
    const issuer = new URL(this.explicitIssuer);
    // RFC 8414 inserts the well-known suffix before a non-root issuer path,
    // after removing its terminating slashes.
    const issuerPath = issuer.pathname === '/' ? '' : issuer.pathname.replace(/\/+$/, '');
    return `${issuer.origin}/.well-known/oauth-authorization-server${issuerPath}`;
  }

  private isAuthorizationServerMetadataRequest(url: URL): boolean {
    // RFC 8414 §3 fixes the origin and path; a cache-busting query must not hide the document.
    const expected = new URL(this.getAuthorizationServerMetadataUrl(url));
    return url.origin === expected.origin && url.pathname === expected.pathname;
  }

  /** Whether this instance is the role-based authorization server with a fixed issuer. */
  get hasExplicitIssuer(): boolean {
    return this.explicitIssuer !== undefined;
  }

  /** Whether a URL is in the RFC 9728 protected-resource metadata namespace. */
  private isProtectedResourceMetadataPath(url: URL): boolean {
    return (
      url.pathname === PROTECTED_RESOURCE_WELL_KNOWN_PREFIX ||
      url.pathname.startsWith(PROTECTED_RESOURCE_WELL_KNOWN_PREFIX + '/')
    );
  }

  private createInvalidClientResponse(
    description: string,
    basicAuthenticationAttempted: boolean,
    internal: OAuthErrorInternal,
    request?: Request
  ): Response {
    return this.createErrorResponse(
      'invalid_client',
      {
        description,
        statusCode: 401,
        ...(basicAuthenticationAttempted ? { headers: { 'WWW-Authenticate': BASIC_AUTH_CHALLENGE } } : {}),
      },
      internal,
      request
    );
  }

  /**
   * Parses and validates a token endpoint request (used for both token exchange and revocation)
   * @param request - The HTTP request to parse
   * @returns Promise with parsed body and client info, or error response
   */
  private async parseTokenEndpointRequest(
    request: Request,
    env: Env & ProviderEnv
  ): Promise<
    | {
        body: any;
        clientInfo: StoredClientInfo;
        /** The method this request authenticated the client with. */
        clientAuthMethod: string;
        isRevocationRequest: boolean;
      }
    | {
        /** A Workload Authorization Grant that presented no client (draft §5). */
        body: any;
        clientInfo: null;
        clientAuthMethod: 'none';
        isRevocationRequest: false;
      }
    | Response
  > {
    // Only accept POST requests
    if (request.method !== 'POST') {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Method not allowed',
          statusCode: 405,
          headers: { Allow: 'POST, OPTIONS' },
        },
        { category: 'token-endpoint-request', reason: 'method_not_allowed' }
      );
    }

    const contentType = request.headers.get('Content-Type') || '';
    let body: any = {};

    // According to OAuth 2.0 RFC 6749/7009, requests MUST use application/x-www-form-urlencoded.
    // Parse the media type strictly: strip any parameters (e.g. "; charset=utf-8") and
    // compare the exact media type. A `includes()` check is too loose and would accept
    // malformed headers such as "application/json, application/x-www-form-urlencoded",
    // which then cause request.formData() to throw and crash the worker.
    const mediaType = contentType.split(';')[0].trim().toLowerCase();
    if (mediaType !== 'application/x-www-form-urlencoded') {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Content-Type must be application/x-www-form-urlencoded',
          statusCode: 400,
        },
        { category: 'token-endpoint-request', reason: 'unsupported_content_type' }
      );
    }

    // Process application/x-www-form-urlencoded. Parsing can still throw if the body is
    // not actually valid form data, so guard it and return a 400 instead of crashing.
    let formData: FormData;
    try {
      formData = await request.formData();
    } catch {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Request body must be valid application/x-www-form-urlencoded data',
          statusCode: 400,
        },
        { category: 'token-endpoint-request', reason: 'malformed_request_body' }
      );
    }
    const processedKeys = new Set<string>();
    for (const key of formData.keys()) {
      if (processedKeys.has(key)) {
        continue;
      }
      processedKeys.add(key);

      // RFC 6749 §3.2 (and OAuth 2.1 §3.2): "Parameters sent without a value MUST be treated as
      // if they were omitted from the request." Applied to the client-authentication parameters,
      // so `client_secret=` from a public client is no credential at all and an empty value never
      // counts as a second authentication method.
      const allValues = CLIENT_AUTHENTICATION_PARAMETERS.has(key)
        ? formData.getAll(key).filter((entry) => entry !== '')
        : formData.getAll(key);
      if (allValues.length === 0) {
        continue;
      }
      // RFC 8707: resource parameter can appear multiple times
      if (key !== 'resource' && allValues.length > 1) {
        return this.createErrorResponse(
          'invalid_request',
          {
            description: `Request parameter "${key}" must not be repeated`,
            statusCode: 400,
          },
          { category: 'token-endpoint-request', reason: 'repeated_parameter', detail: { parameter: key } }
        );
      }

      body[key] = allValues.length > 1 ? allValues : allValues[0];
    }

    // Get client credentials from HTTP Basic auth or form parameters.
    const basicAuthorization = parseBasicAuthorizationHeader(request.headers.get('Authorization'));
    const basicAuthenticationAttempted = basicAuthorization.kind !== 'not-basic';
    // Presence is read from `body`, which holds only parameters sent with a value.
    const sent = (name: string): boolean => body[name] !== undefined;
    const clientAssertionAttempted = sent('client_assertion') || sent('client_assertion_type');
    let clientId = '';
    let clientSecret = '';

    if (basicAuthenticationAttempted) {
      if (sent('client_id') || sent('client_secret') || clientAssertionAttempted) {
        return this.createErrorResponse(
          'invalid_request',
          {
            description: 'Client must not use multiple authentication methods',
            statusCode: 400,
          },
          { category: 'client-authentication', reason: 'multiple_authentication_methods' }
        );
      }

      if (basicAuthorization.kind === 'malformed') {
        return this.createInvalidClientResponse(
          'Client authentication failed: invalid Basic credentials',
          basicAuthenticationAttempted,
          { category: 'client-authentication', reason: 'malformed_basic_credentials' }
        );
      }

      clientId = basicAuthorization.clientId;
      clientSecret = basicAuthorization.clientSecret;
    } else if (clientAssertionAttempted) {
      if (sent('client_secret')) {
        return this.createErrorResponse(
          'invalid_request',
          {
            description: 'Client must not use multiple authentication methods',
            statusCode: 400,
          },
          { category: 'client-authentication', reason: 'multiple_authentication_methods' }
        );
      }
      if (!sent('client_assertion') || !sent('client_assertion_type')) {
        return this.createErrorResponse(
          'invalid_request',
          {
            description: 'client_assertion and client_assertion_type must be sent together',
            statusCode: 400,
          },
          { category: 'client-authentication', reason: 'client_assertion_incomplete' }
        );
      }
      // RFC 7523 §3: client_id is optional alongside an assertion, whose iss names the client.
      // A client_id that disagrees with iss fails the assertion's claim check.
      clientId = body.client_id || readClientAssertionIssuer(body.client_assertion) || '';
    } else {
      clientId = body.client_id;
      clientSecret = body.client_secret || '';
    }

    // A Workload Authorization Grant names no client and needs none (draft §5: "this specification
    // attaches no meaning to client_id"), so a WAG request that presents no client at all skips
    // client identification. One that does present a client is authenticated as usual below.
    if (!clientId && !basicAuthenticationAttempted && !clientAssertionAttempted && !sent('client_secret')) {
      if (this.isClientlessWorkloadGrant(body)) {
        return { body, clientInfo: null, clientAuthMethod: 'none', isRevocationRequest: false };
      }
    }

    if (!clientId) {
      return this.createInvalidClientResponse('Client ID is required', basicAuthenticationAttempted, {
        category: 'client-authentication',
        reason: 'client_id_missing',
      });
    }

    // Verify client exists
    let clientInfo: StoredClientInfo | null;
    try {
      clientInfo = await this.getClient(env, clientId);
    } catch (error) {
      if (error instanceof CimdFetchError) {
        // Same wire response as an unknown client — the CIMD spec prescribes no
        // error body for metadata fetch failures — but the deployer's onError
        // hook receives a stable reason and diagnostic details, so an upstream
        // outage blocking the metadata URL is observable instead of masquerading
        // as an unregistered client.
        return this.createInvalidClientResponse(
          'Client not found',
          basicAuthenticationAttempted,
          {
            category: 'client-id-metadata-document',
            reason: error.reason,
            detail: { metadataUrl: error.metadataUrl, message: error.detail },
          },
          request
        );
      }
      throw error;
    }
    if (!clientInfo) {
      return this.createInvalidClientResponse('Client not found', basicAuthenticationAttempted, {
        category: 'client-authentication',
        reason: 'client_not_found',
      });
    }

    // RFC 7591 methods identify the credential transport. An empty `client_secret=` was dropped
    // above as omitted (RFC 6749 §3.2), so a public client sending one presents `none`.
    const presentedAuthMethod = basicAuthenticationAttempted
      ? 'client_secret_basic'
      : clientAssertionAttempted
        ? 'private_key_jwt'
        : sent('client_secret')
          ? 'client_secret_post'
          : 'none';
    const registeredAuthMethod = clientInfo.tokenEndpointAuthMethod;
    if (
      !isClientAuthMethodAllowed(
        clientInfo,
        presentedAuthMethod,
        !!this.options.clientIdMetadataDocumentEnabled && isClientIdMetadataDocumentUrl(clientInfo.clientId)
      )
    ) {
      return this.createInvalidClientResponse('Client authentication failed', basicAuthenticationAttempted, {
        category: 'client-authentication',
        reason: 'token_endpoint_auth_method_mismatch',
        detail: {
          clientId: clientInfo.clientId,
          registeredMethod: registeredAuthMethod,
          presentedMethod: presentedAuthMethod,
        },
      });
    }

    if (presentedAuthMethod === 'private_key_jwt') {
      const failure = await this.verifyClientAssertion(body, clientInfo, env, request);
      if (failure) return failure;
    } else if (presentedAuthMethod !== 'none') {
      // For confidential clients, validate the secret
      if (!clientSecret) {
        return this.createInvalidClientResponse(
          'Client authentication failed: missing client_secret',
          basicAuthenticationAttempted,
          { category: 'client-authentication', reason: 'client_secret_missing' }
        );
      }

      // Verify the client secret matches
      if (!clientInfo.clientSecret) {
        return this.createInvalidClientResponse(
          'Client authentication failed: client has no registered secret',
          basicAuthenticationAttempted,
          { category: 'client-authentication', reason: 'client_secret_not_registered' }
        );
      }

      const providedSecretHash = await hashSecret(clientSecret);
      if (providedSecretHash !== clientInfo.clientSecret) {
        return this.createInvalidClientResponse(
          'Client authentication failed: invalid client_secret',
          basicAuthenticationAttempted,
          { category: 'client-authentication', reason: 'client_secret_mismatch' }
        );
      }
    }

    // Determine if this is a revocation request
    // RFC 7009: Revocation requests have 'token' parameter but no 'grant_type'
    const isRevocationRequest = !body.grant_type && !!body.token;

    return {
      body,
      clientInfo,
      clientAuthMethod: presentedAuthMethod,
      isRevocationRequest,
    };
  }

  /**
   * Authenticates a `private_key_jwt` request (RFC 7523 §2.2). The method check has already
   * confirmed that the client registered the method, which only a CIMD client with usable keys can.
   * @returns An `invalid_client` response, or `undefined` once the assertion verified and was consumed
   */
  private async verifyClientAssertion(
    body: { client_assertion?: unknown; client_assertion_type?: unknown },
    clientInfo: StoredClientInfo,
    env: Env & ProviderEnv,
    request: Request
  ): Promise<Response | undefined> {
    const keys = clientInfo.clientAssertionKeys;
    const verifier = this.clientAssertionVerifier;
    // Unreachable: only CIMD resolution, which requires the verifier, attaches keys.
    if (!keys || !verifier) throw new Error('private_key_jwt client resolved without keys or a verifier');

    if (body.client_assertion_type !== JWT_BEARER_CLIENT_ASSERTION_TYPE) {
      return this.createInvalidClientResponse('Client authentication failed', false, {
        category: 'client-authentication',
        reason: 'client_assertion_type_unsupported',
        detail: { clientId: clientInfo.clientId, clientAssertionType: String(body.client_assertion_type) },
      });
    }

    const requestUrl = new URL(request.url);
    const verified = await verifier.verify({
      assertion: body.client_assertion,
      clientId: clientInfo.clientId,
      keys,
      issuer: this.getAuthorizationServerIssuer(requestUrl),
      tokenEndpoint: this.getFullEndpointUrl(this.options.tokenEndpoint, requestUrl),
      env,
    });
    if (verified.ok) return undefined;

    return this.createInvalidClientResponse(
      'Client authentication failed',
      false,
      {
        category: 'client-authentication',
        reason: 'client_assertion_invalid',
        detail: { clientId: clientInfo.clientId, ...verified.error },
      },
      request
    );
  }

  /**
   * Checks if a URL matches a specific API route
   * @param url - The URL to check
   * @param route - The API route to check against
   * @returns True if the URL matches the API route
   */
  private matchApiRoute(url: URL, route: string): boolean {
    const pathMatches = (configuredPath: string, rootMatchesDescendants: boolean): boolean => {
      if (configuredPath === '/') return rootMatchesDescendants || url.pathname === '/';
      const normalized = configuredPath.endsWith('/') ? configuredPath.slice(0, -1) : configuredPath;
      return url.pathname === normalized || url.pathname.startsWith(normalized + '/');
    };

    if (this.isPath(route)) {
      return pathMatches(route, false);
    } else {
      const apiUrl = new URL(route);
      return (
        url.origin === apiUrl.origin && pathMatches(apiUrl.pathname, true) && requestCarriesResourceQuery(url, apiUrl)
      );
    }
  }

  /**
   * Finds the appropriate API handler for a URL
   * @param url - The URL to find a handler for
   * @returns The TypedHandler for the URL, or undefined if no handler matches
   */
  private findApiRouteForUrl(url: URL): NormalizedApiRoute<Env> | undefined {
    return this.typedApiHandlers
      .filter(({ route }) => this.matchApiRoute(url, route))
      .sort(
        (left, right) =>
          new URL(right.route, url.origin).pathname.length - new URL(left.route, url.origin).pathname.length
      )[0];
  }

  /**
   * Gets the full URL for an endpoint, using the provided request URL's
   * origin for endpoints specified as just paths
   * @param endpoint - The endpoint configuration (path or full URL)
   * @param requestUrl - The URL of the incoming request
   * @returns The full URL for the endpoint
   */
  private getFullEndpointUrl(endpoint: string, requestUrl: URL): string {
    if (this.isPath(endpoint)) {
      // Role-based endpoints are always scoped to the explicit AS origin.
      const origin = this.explicitIssuer ? new URL(this.explicitIssuer).origin : requestUrl.origin;
      return `${origin}${endpoint}`;
    } else {
      // It's already a full URL
      return endpoint;
    }
  }

  /**
   * Gets the authorization server issuer using the same derivation as RFC 8414 metadata.
   */
  getAuthorizationServerIssuer(requestUrl: URL): string {
    if (this.explicitIssuer) return this.explicitIssuer;
    const tokenEndpoint = this.getFullEndpointUrl(this.options.tokenEndpoint, requestUrl);
    return new URL(tokenEndpoint).origin;
  }

  /**
   * Handles the OAuth metadata discovery endpoint
   * Implements RFC 8414 for OAuth Server Metadata
   * @param requestUrl - The URL of the incoming request
   * @returns Response with OAuth server metadata
   */
  private async handleMetadataDiscovery(requestUrl: URL): Promise<Response> {
    // For endpoints specified as paths, use the request URL's origin
    const tokenEndpoint = this.getFullEndpointUrl(this.options.tokenEndpoint, requestUrl);
    const authorizeEndpoint = this.getFullEndpointUrl(this.options.authorizeEndpoint, requestUrl);

    let registrationEndpoint: string | undefined = undefined;
    if (this.options.clientRegistrationEndpoint) {
      registrationEndpoint = this.getFullEndpointUrl(this.options.clientRegistrationEndpoint, requestUrl);
    }

    const responseTypesSupported = this.serverCapabilities.responseTypes;
    const grantTypesSupported = this.serverCapabilities.grantTypes;
    const authorizationGrantProfilesSupported = [
      ...(this.options.enterpriseManagedAuthorization ? [EMA_ID_JAG_GRANT_PROFILE] : []),
      ...(this.options.workloadAuthorizationGrant ? [WAG_GRANT_PROFILE] : []),
    ];

    const cimdSupported = !!this.options.clientIdMetadataDocumentEnabled && this.hasGlobalFetchStrictlyPublic();
    const metadata = {
      issuer: this.getAuthorizationServerIssuer(requestUrl),
      authorization_endpoint: authorizeEndpoint,
      token_endpoint: tokenEndpoint,
      // RFC 9728 §4. The provider's resource registry is finite and enumerable.
      // Each individual grant/token still receives exactly one of these audiences.
      // RFC 8414 §3.2: claims with zero elements are omitted from the response.
      ...(this.resourceServers.length > 0
        ? { protected_resources: this.resourceServers.map((server) => server.resourceMetadata.resource) }
        : {}),
      // not implemented: jwks_uri
      registration_endpoint: registrationEndpoint,
      scopes_supported: this.options.scopesSupported,
      response_types_supported: responseTypesSupported,
      response_modes_supported: ['query'],
      grant_types_supported: grantTypesSupported,
      // ID-JAG (EMA) and WAG grant profiles, each only when configured (ID-JAG §7.2, WAG draft §8).
      ...(authorizationGrantProfilesSupported.length > 0
        ? { authorization_grant_profiles_supported: authorizationGrantProfilesSupported }
        : {}),
      // private_key_jwt is implemented for CIMD clients, which need the compatibility flag too.
      token_endpoint_auth_methods_supported: [
        ...this.serverCapabilities.tokenEndpointAuthMethods,
        ...(cimdSupported ? ['private_key_jwt'] : []),
      ],
      ...(cimdSupported ? { token_endpoint_auth_signing_alg_values_supported: [...CLIENT_ASSERTION_ALGORITHMS] } : {}),
      // not implemented: service_documentation
      // not implemented: ui_locales_supported
      // not implemented: op_policy_uri
      // not implemented: op_tos_uri
      revocation_endpoint: tokenEndpoint, // Reusing token endpoint for revocation
      // not implemented: revocation_endpoint_auth_methods_supported
      // not implemented: revocation_endpoint_auth_signing_alg_values_supported
      // not implemented: introspection_endpoint
      // not implemented: introspection_endpoint_auth_methods_supported
      // not implemented: introspection_endpoint_auth_signing_alg_values_supported
      code_challenge_methods_supported: this.serverCapabilities.codeChallengeMethods,
      authorization_response_iss_parameter_supported: true,
      // MCP Client ID Metadata Document support (CIMD)
      // Only enabled when global_fetch_strictly_public compat flag is set (for SSRF protection)
      client_id_metadata_document_supported: cimdSupported,
    };

    return new Response(JSON.stringify(metadata), {
      headers: { 'Content-Type': 'application/json' },
    });
  }

  /** Scopes that are baseline requirements of the protected resource itself. */
  private getProtectedResourceScopes(resourceServer: NormalizedResourceServer<Env>): string[] {
    return this.normalizeProtectedResourceScopes(resourceServer.resourceMetadata.scopes_supported ?? []);
  }

  /** Deduplicate resource-facing scopes and remove authorization-server-only capabilities. */
  private normalizeProtectedResourceScopes(scopes: string[]): string[] {
    return baselineResourceScopes(scopes);
  }

  /**
   * Handles the OAuth Protected Resource Metadata endpoint
   * Implements RFC 9728 for OAuth Protected Resource Metadata
   * @param requestUrl - The URL of the incoming request
   * @returns Response with protected resource metadata
   */
  private handleProtectedResourceMetadata(requestUrl: URL, resourceServer: NormalizedResourceServer<Env>): Response {
    const rm = resourceServer.resourceMetadata;
    const authorizationServer = this.getAuthorizationServerIssuer(requestUrl);
    const resourceScopes = this.getProtectedResourceScopes(resourceServer);
    const metadata: Record<string, unknown> = {
      resource: rm.resource,
      authorization_servers: rm.authorization_servers ?? [authorizationServer],
      ...(resourceScopes.length > 0 ? { scopes_supported: resourceScopes } : {}),
      bearer_methods_supported: rm.bearer_methods_supported ?? ['header'],
    };

    if (rm.resource_name) {
      metadata.resource_name = rm.resource_name;
    }

    return new Response(JSON.stringify(metadata), {
      headers: { 'Content-Type': 'application/json' },
    });
  }

  /**
   * Handles client authentication and token issuance via the token endpoint
   * Supports authorization_code and refresh_token grant types
   * @param body - The parsed request body
   * @param clientInfo - The authenticated client information
   * @param env - Cloudflare Worker environment variables
   * @returns Response with token data or error
   */
  private async handleTokenRequest(
    body: any,
    clientInfo: ClientInfo,
    clientAuthMethod: string,
    env: Env & ProviderEnv,
    requestUrl: URL,
    request: Request
  ): Promise<Response> {
    // Handle different grant types. Any `OAuthError` thrown from below
    // (typically from `tokenExchangeCallback` or any code it calls) is
    // converted into a structured OAuth 2.0 `/token` error response.
    // Non-`OAuthError` exceptions are re-thrown so unexpected failures
    // surface as `500 Internal Server Error` and stay visible.
    try {
      const grantType = body.grant_type;
      const supportedGrant =
        grantType === GrantType.AUTHORIZATION_CODE ||
        grantType === GrantType.REFRESH_TOKEN ||
        (grantType === GrantType.TOKEN_EXCHANGE && !!this.options.allowTokenExchangeGrant) ||
        (grantType === GrantType.JWT_BEARER &&
          (!!this.options.enterpriseManagedAuthorization || !!this.options.workloadAuthorizationGrant));

      if (!supportedGrant) {
        return this.createErrorResponse(
          'unsupported_grant_type',
          { description: 'Grant type not supported' },
          { category: 'token-endpoint-request', reason: 'grant_type_not_supported' }
        );
      }

      // RFC 7591 §2 and RFC 6749 §10.6: a client may use only the grant types it registered.
      // refresh_token is implied by authorization_code, because this server issues a refresh
      // token with every authorization-code grant and RFC 7591 clients commonly register only
      // the latter. jwt-bearer stays gated by the EMA and WAG configuration.
      if (grantType !== GrantType.JWT_BEARER && Array.isArray(clientInfo.grantTypes)) {
        const registered = clientInfo.grantTypes;
        const permitted =
          registered.includes(grantType) ||
          (grantType === GrantType.REFRESH_TOKEN && registered.includes(GrantType.AUTHORIZATION_CODE));
        if (!permitted) {
          return this.createErrorResponse(
            'unauthorized_client',
            {
              description: 'The client is not registered for this grant type',
            },
            { category: 'token-endpoint-request', reason: 'grant_type_not_registered' }
          );
        }
      }

      // Validate an explicit resource before any grant-specific callbacks or
      // mutations. Tolerate legacy omission and inherit the configured resource.
      // A refresh validates it against its grant first instead (resolveTokenResource,
      // still before callbacks and writes), so a grant bound to a resource the server
      // no longer hosts gets invalid_grant, not invalid_target.
      if (grantType !== GrantType.REFRESH_TOKEN) {
        this.validateTokenRequestResourceIndicator(body.resource);
      }

      if (grantType === GrantType.AUTHORIZATION_CODE) {
        return await this.handleAuthorizationCodeGrant(body, clientInfo, env);
      } else if (grantType === GrantType.REFRESH_TOKEN) {
        return await this.handleRefreshTokenGrant(body, clientInfo, env);
      } else if (grantType === GrantType.TOKEN_EXCHANGE && this.options.allowTokenExchangeGrant) {
        return await this.handleTokenExchangeGrant(body, clientInfo, env);
      } else if (grantType === GrantType.JWT_BEARER) {
        if (this.routesToWorkloadGrant(body.assertion)) {
          return await this.handleWagGrant(body, env, requestUrl, request);
        }
        return await this.handleJwtBearerGrant(body, clientInfo, clientAuthMethod, env, requestUrl, request);
      }

      // Exhaustive at runtime because unsupported grants returned above.
      throw new Error('Unreachable supported grant type');
    } catch (error) {
      const response = this.createOAuthErrorResponse(error);
      if (response) return response;
      throw error;
    }
  }

  /**
   * Build a structured OAuth token-endpoint response from an OAuth error.
   *
   * The supported form is throwing this package's exported `OAuthError` from
   * token issuance or `tokenExchangeCallback`. Anything else is re-thrown so
   * unexpected failures still surface as 500s.
   */
  /**
   * Run `tokenExchangeCallback`. An `invalid_grant` it throws means the grant can never work again
   * (RFC 6749 §5.2: invalid, expired, or revoked; transient failures are `temporarily_unavailable`),
   * so the grant it ran for is revoked, with its tokens, before the error answers. A failed
   * revocation is logged and the callback's error still answers the request.
   */
  private async callTokenExchangeCallback(
    options: Omit<TokenExchangeCallbackOptions<Env>, 'env'>,
    env: Env & ProviderEnv
  ): Promise<TokenExchangeCallbackResult | void> {
    try {
      return await Promise.resolve(this.options.tokenExchangeCallback!({ ...options, env }));
    } catch (error) {
      if (error instanceof OAuthError && error.code === 'invalid_grant') {
        try {
          await this.createOAuthHelpers(env).revokeGrant(options.grantId, options.userId);
        } catch (revokeError) {
          console.warn(
            `Failed to revoke grant ${options.grantId} after tokenExchangeCallback answered invalid_grant:`,
            revokeError
          );
        }
      }
      throw error;
    }
  }

  private createOAuthErrorResponse(error: unknown): Response | undefined {
    if (!(error instanceof OAuthError)) return undefined;
    return this.createErrorResponse(
      error.code,
      error.options,
      // The library attaches `internal` to its own throws; an OAuthError without one came
      // from a deployer callback (`tokenExchangeCallback` is the documented thrower).
      error.options.internal ?? { category: 'token-exchange-callback', reason: 'callback_error', detail: error }
    );
  }

  /**
   * Build a structured protected-resource response from an external-token error.
   *
   * Only this package's exported `ExternalTokenError` is converted. Standard
   * bearer failures receive an RFC 6750 / RFC 9728 challenge unless the caller
   * supplied one. Other errors retain the pre-existing behavior and are re-thrown.
   */
  private createExternalTokenErrorResponse(
    error: unknown,
    resourceMetadataUrl: string | undefined,
    resourceServer: NormalizedResourceServer<Env>
  ): Response | undefined {
    if (!(error instanceof ExternalTokenError)) return undefined;

    const headers = error.headers ?? {};
    const hasChallenge = Object.keys(headers).some((name) => name.toLowerCase() === 'www-authenticate');
    const isBearerError =
      (error.code === 'invalid_token' && error.statusCode === 401) ||
      (error.code === 'insufficient_scope' && error.statusCode === 403);

    let challengeHeaders: Record<string, string> | undefined;
    if (isBearerError && !hasChallenge) {
      const requiredScopes = [...new Set(error.requiredScopes ?? [])];
      if (requiredScopes.some((scope) => !isValidOAuthScopeToken(scope))) {
        throw new TypeError('ExternalTokenError requiredScopes must contain valid OAuth scope tokens');
      }
      challengeHeaders = {
        ...headers,
        'WWW-Authenticate': this.buildWwwAuthenticateHeader(
          resourceMetadataUrl,
          error.code,
          undefined,
          requiredScopes,
          resourceServer
        ),
      };
    }

    return this.createErrorResponse(
      error.code,
      {
        description: error.description,
        statusCode: error.statusCode,
        headers: challengeHeaders ?? headers,
      },
      { category: 'protected-resource', reason: 'resolver_rejected', detail: error }
    );
  }

  /**
   * Handles the authorization code grant type
   * Exchanges an authorization code for access and refresh tokens
   * @param body - The parsed request body
   * @param clientInfo - The authenticated client information
   * @param env - Cloudflare Worker environment variables
   * @returns Response with token data or error
   */
  private async handleAuthorizationCodeGrant(
    body: any,
    clientInfo: ClientInfo,
    env: Env & ProviderEnv
  ): Promise<Response> {
    const code = body.code;
    const redirectUri = body.redirect_uri;
    const codeVerifier = body.code_verifier;

    if (!code) {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'Authorization code is required' },
        { category: 'authorization-code-grant', reason: 'code_missing' }
      );
    }

    // Parse the authorization code to extract user ID and grant ID
    const codeParts = code.split(':');
    if (codeParts.length !== 3) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Invalid authorization code format' },
        { category: 'authorization-code-grant', reason: 'code_malformed' }
      );
    }

    const [userId, grantId, _] = codeParts;

    // Get the grant
    const grantKey = `grant:${userId}:${grantId}`;
    const grantData: Grant | null = await env.OAUTH_KV.get(grantKey, { type: 'json' });

    if (!grantData) {
      return this.createErrorResponse(
        'invalid_grant',
        {
          description: 'Grant not found or authorization code expired',
        },
        { category: 'authorization-code-grant', reason: 'grant_not_found' }
      );
    }

    // Verify the authorization code by comparing its hash to the one in the grant.
    // This is checked before any other action so that a submitted code that does
    // not match the one issued for this grant has no effect on the grant.
    const codeHash = await hashSecret(code);
    if (!grantData.authCodeId || codeHash !== grantData.authCodeId) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Invalid authorization code' },
        { category: 'authorization-code-grant', reason: 'code_mismatch' }
      );
    }

    // Verify client ID matches before taking any action on the grant
    if (grantData.clientId !== clientInfo.clientId) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Client ID mismatch' },
        { category: 'authorization-code-grant', reason: 'client_mismatch' }
      );
    }

    // If the authorization code has already been exchanged (the wrapped key has
    // been removed), this is a replay of a valid code by the legitimate client.
    // Per RFC 6749 Section 10.5, revoke all tokens issued from the first exchange
    // as a precaution against replay attacks.
    if (!grantData.authCodeWrappedKey) {
      try {
        await this.createOAuthHelpers(env).revokeGrant(grantId, userId);
      } catch {
        // Best-effort revocation — always return invalid_grant per RFC 6749 §10.5
      }
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Authorization code already used' },
        { category: 'authorization-code-grant', reason: 'code_replayed' }
      );
    }

    // Validate the stored method before deciding whether PKCE is active. Only S256 passes: older
    // versions could persist plain or unknown methods, and those grants must not fall back to the
    // non-PKCE path or be compared as plain.
    try {
      if (grantData.codeChallenge) {
        validatePkceCodeChallengeMethod(this.serverCapabilities, grantData.codeChallengeMethod);
      } else {
        normalizePkceCodeChallengeMethod(grantData.codeChallengeMethod);
      }
    } catch (error) {
      return this.createErrorResponse(
        'invalid_grant',
        {
          description: error instanceof Error ? error.message : 'Invalid PKCE code_challenge_method',
        },
        { category: 'authorization-code-grant', reason: 'pkce_method_invalid', detail: error }
      );
    }

    // Check if PKCE is being used
    const isPkceEnabled = !!grantData.codeChallenge;

    // OAuth 2.1 requires redirect_uri parameter unless PKCE is used
    if (!redirectUri && !isPkceEnabled) {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'redirect_uri is required when not using PKCE',
        },
        { category: 'authorization-code-grant', reason: 'redirect_uri_missing' }
      );
    }

    // Verify redirect URI if provided
    if (redirectUri && !isValidRedirectUri(redirectUri, clientInfo.redirectUris)) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Invalid redirect URI' },
        { category: 'authorization-code-grant', reason: 'redirect_uri_invalid' }
      );
    }

    // OAuth 2.1 §4.1.3: a redirect_uri on the token request must be identical to the one
    // the authorization request used. Grants written before the redirect URI was recorded
    // keep only the registered-list check above.
    if (redirectUri && grantData.redirectUri !== undefined && redirectUri !== grantData.redirectUri) {
      return this.createErrorResponse(
        'invalid_grant',
        {
          description: 'redirect_uri does not match the authorization request',
        },
        { category: 'authorization-code-grant', reason: 'redirect_uri_mismatch' }
      );
    }

    // Reject if code_verifier is provided but PKCE wasn't used in authorization
    if (!isPkceEnabled && codeVerifier) {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'code_verifier provided for a flow that did not use PKCE',
        },
        { category: 'authorization-code-grant', reason: 'unexpected_code_verifier' }
      );
    }

    // Verify PKCE code_verifier if code_challenge was provided during authorization
    if (isPkceEnabled) {
      if (!codeVerifier) {
        return this.createErrorResponse(
          'invalid_request',
          { description: 'code_verifier is required for PKCE' },
          { category: 'authorization-code-grant', reason: 'code_verifier_missing' }
        );
      }

      // Verify the code verifier against the stored S256 code challenge.
      const hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
      const calculatedChallenge = base64UrlEncode(String.fromCharCode(...new Uint8Array(hashBuffer)));

      if (calculatedChallenge !== grantData.codeChallenge) {
        return this.createErrorResponse(
          'invalid_grant',
          { description: 'Invalid PKCE code_verifier' },
          { category: 'authorization-code-grant', reason: 'code_verifier_mismatch' }
        );
      }
    }

    // Resolve the token audience before consuming the authorization code.
    const resourceResolution = this.resolveTokenResource(body.resource, grantData);
    const audience = resourceResolution.audience;

    // Define the access token TTL, may be updated by callback if provided
    let accessTokenTTL = this.options.accessTokenTTL!;
    // Define the refresh token TTL, may be updated by callback if provided
    let refreshTokenTTL = this.options.refreshTokenTTL;

    // Get the encryption key for props by unwrapping it using the auth code
    const encryptionKey = await unwrapKeyWithToken(code, grantData.authCodeWrappedKey!);

    // Default to using the same encryption key and props for both grant and access token
    let grantEncryptionKey = encryptionKey;
    let accessTokenEncryptionKey = encryptionKey;
    let encryptedAccessTokenProps = grantData.encryptedProps;

    // Parse and validate scope parameter for downscoping (RFC 6749 Section 3.3)
    // The token request can include a scope parameter to request a subset of the granted scopes
    let tokenScopes: string[] = this.downscope(body.scope, grantData.scope);
    if (grantsNoneOfTheRequestedScopes(body.scope, tokenScopes)) {
      return this.createErrorResponse(
        'invalid_scope',
        { description: 'None of the requested scopes were granted' },
        { category: 'authorization-code-grant', reason: 'scope_not_granted' }
      );
    }

    // Process token exchange callback if provided
    if (this.options.tokenExchangeCallback) {
      // Decrypt the existing props to provide them to the callback
      const decryptedProps = await decryptProps(encryptionKey, grantData.encryptedProps);

      // Default to using the original props for both grant and token
      let grantProps = decryptedProps;
      let accessTokenProps = decryptedProps;

      const callbackOptions: Omit<TokenExchangeCallbackOptions<Env>, 'env'> = {
        grantType: GrantType.AUTHORIZATION_CODE,
        clientId: clientInfo.clientId,
        subjectClientId: grantData.clientId,
        userId: userId,
        grantId: grantId,
        scope: grantData.scope,
        requestedScope: tokenScopes,
        resource: audience,
        props: decryptedProps,
      };

      const callbackResult = await this.callTokenExchangeCallback(callbackOptions, env);

      if (callbackResult) {
        // Use the returned props if provided, otherwise keep the original props
        if (callbackResult.newProps) {
          grantProps = callbackResult.newProps;

          // If accessTokenProps wasn't explicitly specified, use the updated newProps for the token too
          // This ensures token props are updated when only newProps are specified
          if (!callbackResult.accessTokenProps) {
            accessTokenProps = callbackResult.newProps;
          }
        }

        // If accessTokenProps was explicitly specified, use those
        if (callbackResult.accessTokenProps) {
          accessTokenProps = callbackResult.accessTokenProps;
        }

        // If accessTokenTTL was specified, use that for this token
        if (callbackResult.accessTokenTTL !== undefined) {
          accessTokenTTL = callbackResult.accessTokenTTL;
        }

        // A new grant's lifetime. Undefined means "not set", never "no expiry": a callback passing
        // through an upstream's missing `refresh_expires_in` keeps the provider's lifetime.
        // (`refreshTokenIdleTTL` applies to refreshes only and is ignored here, so one callback can
        // return both for every grant type.)
        if (callbackResult.refreshTokenTTL !== undefined) {
          if (!isValidRefreshTokenTTL(callbackResult.refreshTokenTTL)) {
            return this.createErrorResponse(
              'invalid_request',
              {
                description: `refreshTokenTTL must be 0 (no refresh token) or an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds`,
              },
              { category: 'authorization-code-grant', reason: 'refresh_token_ttl_invalid' }
            );
          }
          refreshTokenTTL = callbackResult.refreshTokenTTL;
        }

        // If accessTokenScope was specified, use it for this token
        if (callbackResult.accessTokenScope) {
          tokenScopes = this.downscope(callbackResult.accessTokenScope, grantData.scope);
        }
      }

      // Re-encrypt the potentially updated grant props
      const grantResult = await encryptProps(grantProps);
      grantData.encryptedProps = grantResult.encryptedData;
      grantEncryptionKey = grantResult.key;

      // Re-encrypt the access token props if they're different from grant props
      if (accessTokenProps !== grantProps) {
        const tokenResult = await encryptProps(accessTokenProps);
        encryptedAccessTokenProps = tokenResult.encryptedData;
        accessTokenEncryptionKey = tokenResult.key;
      } else {
        // If they're the same, use the grant's encrypted data and key
        encryptedAccessTokenProps = grantData.encryptedProps;
        accessTokenEncryptionKey = grantEncryptionKey;
      }
    }

    // Reject callback-provided TTLs before consuming the authorization code,
    // backfilling its grant resource, or writing any grant/token state.
    if (!isValidAccessTokenTTL(accessTokenTTL)) {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Requested token lifetime must be at least 60 seconds',
        },
        { category: 'authorization-code-grant', reason: 'requested_ttl_too_short' }
      );
    }

    // Calculate the access token expiration time (after callback might have updated TTL)
    const now = Math.floor(Date.now() / 1000);

    // Determine if we should issue a refresh token
    const useRefreshToken = refreshTokenTTL !== 0;

    // Update the grant:
    // - Retain the auth code hash so a replayed code can be verified before acting
    // - Remove PKCE-related fields (one-time use)
    // - Remove auth code wrapped key (no longer needed); its absence marks the
    //   code as used so a subsequent replay can be detected
    delete grantData.codeChallenge;
    delete grantData.codeChallengeMethod;
    delete grantData.authCodeWrappedKey;

    // Only generate refresh token if issuing one
    let refreshToken: string | undefined;

    if (useRefreshToken) {
      const refreshTokenSecret = generateRandomString(TOKEN_LENGTH);
      refreshToken = `${userId}:${grantId}:${refreshTokenSecret}`;
      const refreshTokenId = await generateTokenId(refreshToken);
      const refreshTokenWrappedKey = await wrapKeyWithToken(refreshToken, grantEncryptionKey);

      // Calculate expiration if TTL is defined
      const expiresAt = refreshTokenTTL !== undefined ? now + refreshTokenTTL : undefined;

      // Add refresh token data to grant
      grantData.refreshTokenId = refreshTokenId;
      grantData.refreshTokenWrappedKey = refreshTokenWrappedKey;
      grantData.previousRefreshTokenId = undefined; // No previous token for first use
      grantData.previousRefreshTokenWrappedKey = undefined; // No previous token for first use
      grantData.expiresAt = expiresAt;
    } else {
      // Without a refresh token the grant is useless once its access token expires: let KV drop it
      // then, rather than keeping it for good.
      grantData.expiresAt = now + accessTokenTTL;
    }

    if (resourceResolution.grantResourceBackfill) {
      grantData.resource = resourceResolution.grantResourceBackfill;
    }

    // Save the updated grant with TTL matching refresh token expiration (if any)
    await this.saveGrantWithTTL(env, grantKey, grantData, now);

    // Create and store access token with potentially narrowed scopes
    const accessToken = await this.createAccessToken({
      userId,
      grantId,
      clientId: grantData.clientId,
      scope: tokenScopes,
      encryptedProps: encryptedAccessTokenProps,
      encryptionKey: accessTokenEncryptionKey,
      expiresIn: accessTokenTTL,
      audience,
      env,
    });

    // Build the response
    const tokenResponse: TokenResponse = {
      access_token: accessToken,
      token_type: 'bearer',
      expires_in: accessTokenTTL,
      scope: tokenScopes.join(' '),
      resource: audience,
    };

    if (refreshToken) {
      tokenResponse.refresh_token = refreshToken;
    }

    // RFC 6749 §5.1 — responses containing tokens must not be cached.
    return new Response(JSON.stringify(tokenResponse), {
      headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
    });
  }

  /**
   * Handles the refresh token grant type
   * Issues a new access token using a refresh token
   * @param body - The parsed request body
   * @param clientInfo - The authenticated client information
   * @param env - Cloudflare Worker environment variables
   * @returns Response with token data or error
   */
  private async handleRefreshTokenGrant(body: any, clientInfo: ClientInfo, env: Env & ProviderEnv): Promise<Response> {
    const refreshToken = body.refresh_token;

    if (!refreshToken) {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'Refresh token is required' },
        { category: 'refresh-token-grant', reason: 'refresh_token_missing' }
      );
    }

    // Parse the token to extract user ID and grant ID
    const tokenParts = refreshToken.split(':');
    if (tokenParts.length !== 3) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Invalid token format' },
        { category: 'refresh-token-grant', reason: 'refresh_token_malformed' }
      );
    }

    const [userId, grantId, _] = tokenParts;

    // Calculate the token hash
    const providedTokenHash = await generateTokenId(refreshToken);

    // Get the associated grant using userId in the key
    const grantKey = `grant:${userId}:${grantId}`;
    const grantData: Grant | null = await env.OAUTH_KV.get(grantKey, { type: 'json' });

    if (!grantData) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Grant not found' },
        { category: 'refresh-token-grant', reason: 'grant_not_found' }
      );
    }

    // Check if the provided token matches either the current or previous refresh token
    const isCurrentToken = grantData.refreshTokenId === providedTokenHash;
    const isPreviousToken = grantData.previousRefreshTokenId === providedTokenHash;

    if (!isCurrentToken && !isPreviousToken) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Invalid refresh token' },
        { category: 'refresh-token-grant', reason: 'refresh_token_mismatch' }
      );
    }

    // Verify client ID matches
    if (grantData.clientId !== clientInfo.clientId) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Client ID mismatch' },
        { category: 'refresh-token-grant', reason: 'client_mismatch' }
      );
    }

    // Check if the refresh token has expired.
    // Cloudflare KV requires absolute expirations to be at least 60 seconds in the
    // future. Rotating the grant re-saves it with `{ expiration: grantData.expiresAt }`,
    // so a grant with less than 60 seconds of life remaining cannot be written back to
    // KV and would otherwise surface as an uncaught "KV PUT failed: 400 Invalid
    // expiration" error. Treat such near-expiry grants as already expired instead.
    if (grantData.expiresAt !== undefined) {
      const now = Math.floor(Date.now() / 1000);
      if (grantData.expiresAt - now < KV_MIN_EXPIRATION_TTL_SECONDS) {
        return this.createErrorResponse(
          'invalid_grant',
          { description: 'Refresh token has expired' },
          { category: 'refresh-token-grant', reason: 'refresh_token_expired' }
        );
      }
    }

    // Resolve the token audience before callbacks, rotation, or storage writes.
    const resourceResolution = this.resolveTokenResource(body.resource, grantData);
    const audience = resourceResolution.audience;

    // Generate new access token with embedded user and grant IDs
    const accessTokenSecret = generateRandomString(TOKEN_LENGTH);
    const newAccessToken = `${userId}:${grantId}:${accessTokenSecret}`;
    const accessTokenId = await generateTokenId(newAccessToken);

    // Define the access token TTL, may be updated by callback if provided
    let accessTokenTTL = this.options.accessTokenTTL!;
    // Idle lifetime for the refreshed grant: the callback's answer for this refresh, else the
    // provider's setting, else none, which leaves the grant's expiry where the code exchange put it.
    let refreshTokenIdleTTL = this.options.refreshTokenIdleTTL;

    // Determine which wrapped key to use for unwrapping
    let wrappedKeyToUse: string;
    if (isCurrentToken) {
      wrappedKeyToUse = grantData.refreshTokenWrappedKey!;
    } else {
      wrappedKeyToUse = grantData.previousRefreshTokenWrappedKey!;
    }

    // Unwrap the encryption key using the refresh token
    const encryptionKey = await unwrapKeyWithToken(refreshToken, wrappedKeyToUse);

    // Default to using the same encryption key and props for both grant and access token
    let grantEncryptionKey = encryptionKey;
    let accessTokenEncryptionKey = encryptionKey;
    let encryptedAccessTokenProps = grantData.encryptedProps;

    // Parse and validate scope parameter for downscoping (RFC 6749 Section 3.3)
    // The token request can include a scope parameter to request a subset of the granted scopes
    let tokenScopes = this.downscope(body.scope, grantData.scope);
    if (grantsNoneOfTheRequestedScopes(body.scope, tokenScopes)) {
      return this.createErrorResponse(
        'invalid_scope',
        { description: 'None of the requested scopes were granted' },
        { category: 'refresh-token-grant', reason: 'scope_not_granted' }
      );
    }

    // Track whether grant props changed
    let grantPropsChanged = false;

    // Process token exchange callback if provided
    if (this.options.tokenExchangeCallback) {
      // Decrypt the existing props to provide them to the callback
      const decryptedProps = await decryptProps(encryptionKey, grantData.encryptedProps);

      // Default to using the original props for both grant and token
      let grantProps = decryptedProps;
      let accessTokenProps = decryptedProps;

      const callbackOptions: Omit<TokenExchangeCallbackOptions<Env>, 'env'> = {
        grantType: GrantType.REFRESH_TOKEN,
        clientId: clientInfo.clientId,
        subjectClientId: grantData.clientId,
        userId: userId,
        grantId: grantId,
        scope: grantData.scope,
        requestedScope: tokenScopes,
        resource: audience,
        props: decryptedProps,
      };

      const callbackResult = await this.callTokenExchangeCallback(callbackOptions, env);

      if (callbackResult) {
        // Use the returned props if provided, otherwise keep the original props
        if (callbackResult.newProps) {
          grantProps = callbackResult.newProps;
          grantPropsChanged = true;

          // If accessTokenProps wasn't explicitly specified, use the updated newProps for the token too
          // This ensures token props are updated when only newProps are specified
          if (!callbackResult.accessTokenProps) {
            accessTokenProps = callbackResult.newProps;
          }
        }

        // If accessTokenProps was explicitly specified, use those
        if (callbackResult.accessTokenProps) {
          accessTokenProps = callbackResult.accessTokenProps;
        }

        // If accessTokenTTL was specified, use that for this token
        if (callbackResult.accessTokenTTL !== undefined) {
          accessTokenTTL = callbackResult.accessTokenTTL;
        }

        // `refreshTokenTTL` sets a new grant's lifetime and is ignored on refresh, so one callback can
        // return it for every grant type; a refresh extends a grant through `refreshTokenIdleTTL`.

        // The callback may set this refresh's idle lifetime, typically to match an upstream
        // refresh token it has just rotated.
        if (callbackResult.refreshTokenIdleTTL !== undefined) {
          if (!isValidAccessTokenTTL(callbackResult.refreshTokenIdleTTL)) {
            return this.createErrorResponse(
              'invalid_request',
              {
                description: `refreshTokenIdleTTL must be an integer of at least ${KV_MIN_EXPIRATION_TTL_SECONDS} seconds`,
              },
              { category: 'refresh-token-grant', reason: 'refresh_token_idle_ttl_invalid' }
            );
          }
          refreshTokenIdleTTL = callbackResult.refreshTokenIdleTTL;
        }

        // If accessTokenScope was specified, use it for this token
        if (callbackResult.accessTokenScope) {
          tokenScopes = this.downscope(callbackResult.accessTokenScope, grantData.scope);
        }
      }

      // Only re-encrypt the grant props if they've changed
      if (grantPropsChanged) {
        // Re-encrypt the updated grant props
        const grantResult = await encryptProps(grantProps);
        grantData.encryptedProps = grantResult.encryptedData;

        // If the encryption key changed, we need to re-wrap the previous token key
        if (grantResult.key !== encryptionKey) {
          grantEncryptionKey = grantResult.key;
          wrappedKeyToUse = await wrapKeyWithToken(refreshToken, grantEncryptionKey);
        } else {
          grantEncryptionKey = grantResult.key;
        }
      }

      // Re-encrypt the access token props if they're different from grant props
      if (accessTokenProps !== grantProps) {
        const tokenResult = await encryptProps(accessTokenProps);
        encryptedAccessTokenProps = tokenResult.encryptedData;
        accessTokenEncryptionKey = tokenResult.key;
      } else {
        // If they're the same, use the grant's encrypted data and key
        encryptedAccessTokenProps = grantData.encryptedProps;
        accessTokenEncryptionKey = grantEncryptionKey;
      }
    }

    // Calculate the access token expiration time (after callback might have updated TTL)
    const now = Math.floor(Date.now() / 1000);

    // Re-check expiry against the post-callback clock. The expiry check above runs before
    // the tokenExchangeCallback, which may take long enough (e.g. an upstream network
    // refresh) that the grant now has less than KV's 60-second minimum remaining. Both the
    // grant write below and the access token write (whose TTL is clamped to the grant's
    // remaining lifetime) would then be rejected by KV with a 400. Treat the grant as
    // expired here so we return a clean invalid_grant rather than an uncaught 500. No grant
    // mutation or token write has happened yet, so returning now leaves no partial state.
    if (grantData.expiresAt !== undefined && grantData.expiresAt - now < KV_MIN_EXPIRATION_TTL_SECONDS) {
      return this.createErrorResponse(
        'invalid_grant',
        { description: 'Refresh token has expired' },
        { category: 'refresh-token-grant', reason: 'refresh_token_expired' }
      );
    }

    // Sliding expiry. This runs after the re-check above, so a grant that expired while the
    // callback ran is not revived, and before the access-token clamp below, so the new access
    // token may outlive the expiry being replaced. The grant write further down commits the
    // new expiry, as the record's KV expiration, together with the refresh-token rotation: a
    // refresh that fails before that write leaves the old expiry, and one that fails after it
    // leaves a rotated, extended grant that the client's still-valid previous token retries.
    if (refreshTokenIdleTTL !== undefined) {
      grantData.expiresAt = now + refreshTokenIdleTTL;
    }

    // Clamp access token TTL to not exceed refresh token's remaining lifetime
    if (grantData.expiresAt !== undefined) {
      const remainingRefreshTokenLifetime = grantData.expiresAt - now;
      if (remainingRefreshTokenLifetime > 0) {
        accessTokenTTL = Math.min(accessTokenTTL, remainingRefreshTokenLifetime);
      }
    }

    // The access token below is written with a relative `expirationTtl`, which KV rejects
    // when under 60 seconds. With the re-check above the grant has >=60s remaining, so the
    // only way to land here is a tokenExchangeCallback returning an `accessTokenTTL` below
    // the minimum. Reject before rotating/saving the grant rather than crashing on the write.
    if (!isValidAccessTokenTTL(accessTokenTTL)) {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Requested token lifetime must be at least 60 seconds',
        },
        { category: 'refresh-token-grant', reason: 'requested_ttl_too_short' }
      );
    }

    const accessTokenExpiresAt = now + accessTokenTTL;

    // Wrap the access token key
    const accessTokenWrappedKey = await wrapKeyWithToken(newAccessToken, accessTokenEncryptionKey);

    // Generate new refresh token for rotation
    const refreshTokenSecret = generateRandomString(TOKEN_LENGTH);
    const newRefreshToken = `${userId}:${grantId}:${refreshTokenSecret}`;
    const newRefreshTokenId = await generateTokenId(newRefreshToken);
    const newRefreshTokenWrappedKey = await wrapKeyWithToken(newRefreshToken, grantEncryptionKey);

    // Update the grant with the token rotation information
    // The token which the client used this time becomes the "previous" token, so that the client
    // can always use the same token again next time. This might technically violate OAuth 2.1's
    // requirement that refresh tokens be single-use. However, this requirement violates the laws
    // of distributed systems. It's important that the client can always retry when a transient
    // failure occurs. Under the strict requirement, if the failure occurred after the server
    // rotated the token but before the client managed to store the updated token, then the client
    // no longer has any valid refresh token and has effectively lost its grant. That's bad! So
    // instead, we don't invalidate the old token until the client successfully uses a newer token.
    // This provides most of the security benefits (tokens still rotate naturally) but without
    // being inherently unreliable.
    grantData.previousRefreshTokenId = providedTokenHash;
    grantData.previousRefreshTokenWrappedKey = wrappedKeyToUse;

    // The newly-generated token becomes the new "current" token.
    grantData.refreshTokenId = newRefreshTokenId;
    grantData.refreshTokenWrappedKey = newRefreshTokenWrappedKey;

    if (resourceResolution.grantResourceBackfill) {
      grantData.resource = resourceResolution.grantResourceBackfill;
    }

    // Save the updated grant with TTL if applicable
    await this.saveGrantWithTTL(env, grantKey, grantData, now);

    // Store new access token with denormalized grant information
    const accessTokenData: Token = {
      id: accessTokenId,
      grantId: grantId,
      userId: userId,
      createdAt: now,
      expiresAt: accessTokenExpiresAt,
      audience: audience,
      scope: tokenScopes,
      wrappedEncryptionKey: accessTokenWrappedKey,
      grant: {
        clientId: grantData.clientId,
        scope: grantData.scope,
        encryptedProps: encryptedAccessTokenProps,
      },
    };

    // Save access token with TTL (using the potentially callback-provided TTL)
    try {
      await env.OAUTH_KV.put(`token:${userId}:${grantId}:${accessTokenId}`, JSON.stringify(accessTokenData), {
        expirationTtl: accessTokenTTL,
      });
    } catch (error) {
      this.throwRetryableTokenStorageErrorIfKvRateLimited(error);
      throw error;
    }

    // Build the response
    const tokenResponse: TokenResponse = {
      access_token: newAccessToken,
      token_type: 'bearer',
      expires_in: accessTokenTTL,
      refresh_token: newRefreshToken,
      scope: tokenScopes.join(' '),
      resource: audience,
    };

    // RFC 6749 §5.1 — responses containing tokens must not be cached.
    return new Response(JSON.stringify(tokenResponse), {
      headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
    });
  }

  /**
   * Core token exchange logic (RFC 8693)
   * Performs the actual token exchange operation
   * This method is not private because `OAuthHelpers` needs to call it. Note that since
   * `OAuthProviderImpl` is not exposed outside this module, this is still effectively
   * module-private.
   * @param subjectToken - The subject token to exchange
   * @param requestedScopes - Optional requested scopes, limited to the subject token's scopes
   * @param requestedResource - Optional resource/audience; when present, it must match the configured canonical resource
   * @param expiresIn - Optional TTL override in seconds
   * @param clientInfo - The client making the exchange request
   * @param env - Cloudflare Worker environment variables
   * @returns Promise resolving to token response
   * @throws OAuthError with OAuth error code and description
   */
  async exchangeToken(
    subjectToken: string,
    requestedScopes: string[] | undefined,
    requestedResource: string | string[] | undefined,
    expiresIn: number | undefined,
    clientInfo: ClientInfo,
    env: Env & ProviderEnv
  ): Promise<TokenResponse & { issued_token_type?: string }> {
    // Unwrap and validate the subject token
    // RFC 8693 §2.2.2: an invalid or unacceptable subject token is `invalid_request`.
    const tokenSummary = await this.unwrapToken(subjectToken, env);
    if (!tokenSummary) {
      throw new OAuthError('invalid_request', {
        description: 'Invalid or expired subject token',
        internal: { category: 'token-exchange-grant', reason: 'subject_token_invalid' },
      });
    }

    // Get the grant to access resource information
    const grantKey = `grant:${tokenSummary.userId}:${tokenSummary.grantId}`;
    const grantData: Grant | null = await env.OAUTH_KV.get(grantKey, { type: 'json' });
    if (!grantData) {
      throw new OAuthError('invalid_request', {
        description: 'Grant not found',
        internal: { category: 'token-exchange-grant', reason: 'grant_not_found' },
      });
    }

    // A token is exchanged by the client it was issued to unless the deployment's
    // tokenExchangeCallback explicitly allows the cross-client case (RFC 8693 §1.1
    // impersonation is policy, never the default).
    const crossClientExchange = grantData.clientId !== clientInfo.clientId;
    const crossClientRejection = () =>
      new OAuthError('invalid_request', {
        description: 'The subject token was issued to a different client',
        internal: { category: 'token-exchange-grant', reason: 'cross_client_subject_token' },
      });
    if (crossClientExchange && !this.options.tokenExchangeCallback) {
      throw crossClientRejection();
    }

    // An exchanged token inherits the subject token's scopes unless a narrower subset is requested.
    let tokenScopes: string[] = this.downscope(requestedScopes, tokenSummary.scope);
    if (grantsNoneOfTheRequestedScopes(requestedScopes, tokenScopes)) {
      throw new OAuthError('invalid_scope', {
        description: 'None of the requested scopes were granted',
        internal: { category: 'token-exchange-grant', reason: 'scope_not_granted' },
      });
    }

    const newAudience = this.resolveTokenExchangeResource(requestedResource, tokenSummary.audience);

    // Determine TTL for new token
    const now = Math.floor(Date.now() / 1000);
    const subjectTokenRemainingLifetime = tokenSummary.expiresAt - now;

    // The issued token's TTL is clamped to the subject token's remaining lifetime below.
    // Cloudflare KV rejects writes whose expiration is less than 60 seconds away, so a
    // subject token in its final <60s would produce an unstorable access token and an
    // uncaught 500. Treat such a near-expiry subject token as not exchangeable instead.
    if (subjectTokenRemainingLifetime < KV_MIN_EXPIRATION_TTL_SECONDS) {
      throw new OAuthError('invalid_request', {
        description: 'Subject token is too close to expiry to exchange',
        internal: { category: 'token-exchange-grant', reason: 'subject_token_near_expiry' },
      });
    }

    let accessTokenTTL = this.options.accessTokenTTL ?? DEFAULT_ACCESS_TOKEN_TTL;

    // If expiresIn is provided, use it but clamp to subject token's remaining lifetime
    if (expiresIn !== undefined) {
      if (expiresIn <= 0) {
        throw new OAuthError('invalid_request', {
          description: 'Invalid expires_in parameter',
          internal: { category: 'token-exchange-grant', reason: 'expires_in_invalid' },
        });
      }
      accessTokenTTL = Math.min(expiresIn, subjectTokenRemainingLifetime);
    } else {
      // Default to subject token's remaining lifetime or configured TTL, whichever is smaller
      accessTokenTTL = Math.min(accessTokenTTL, subjectTokenRemainingLifetime);
    }

    // Get the subject token data to access encryption key
    const subjectTokenData: Token | null = await env.OAUTH_KV.get(
      `token:${tokenSummary.userId}:${tokenSummary.grantId}:${tokenSummary.id}`,
      { type: 'json' }
    );

    if (!subjectTokenData) {
      throw new OAuthError('invalid_request', {
        description: 'Subject token data not found',
        internal: { category: 'token-exchange-grant', reason: 'subject_token_data_missing' },
      });
    }

    // Unwrap the encryption key from the subject token
    const encryptionKey = await unwrapKeyWithToken(subjectToken, subjectTokenData.wrappedEncryptionKey);

    // Use the same props as the subject token
    let accessTokenEncryptionKey = encryptionKey;
    let encryptedAccessTokenProps = subjectTokenData.grant.encryptedProps;

    // Process token exchange callback if provided
    if (this.options.tokenExchangeCallback) {
      const decryptedProps = await decryptProps(encryptionKey, subjectTokenData.grant.encryptedProps);

      const callbackOptions: Omit<TokenExchangeCallbackOptions<Env>, 'env'> = {
        grantType: GrantType.TOKEN_EXCHANGE,
        clientId: clientInfo.clientId,
        subjectClientId: grantData.clientId,
        userId: tokenSummary.userId,
        grantId: tokenSummary.grantId,
        scope: tokenSummary.grant.scope,
        requestedScope: tokenScopes,
        resource: newAudience,
        props: decryptedProps,
      };

      const callbackResult = await this.callTokenExchangeCallback(callbackOptions, env);
      if (crossClientExchange && callbackResult?.allowCrossClientExchange !== true) {
        throw crossClientRejection();
      }

      if (callbackResult) {
        let accessTokenProps = decryptedProps;

        if (callbackResult.newProps) {
          // If accessTokenProps wasn't explicitly specified, use the updated newProps
          if (!callbackResult.accessTokenProps) {
            accessTokenProps = callbackResult.newProps;
          }
        }

        if (callbackResult.accessTokenProps) {
          accessTokenProps = callbackResult.accessTokenProps;
        }

        if (callbackResult.accessTokenTTL !== undefined) {
          // Clamp to subject token's remaining lifetime
          accessTokenTTL = Math.min(callbackResult.accessTokenTTL, subjectTokenRemainingLifetime);
        }

        // Token exchange issues no refresh token, so there is no grant lifetime to slide.

        // Re-encrypt the access token props if they changed
        if (accessTokenProps !== decryptedProps) {
          const tokenResult = await encryptProps(accessTokenProps);
          encryptedAccessTokenProps = tokenResult.encryptedData;
          accessTokenEncryptionKey = tokenResult.key;
        }

        // If accessTokenScope was specified, use it for this token while preserving
        // the subject token as the upper bound.
        if (callbackResult.accessTokenScope) {
          tokenScopes = this.downscope(callbackResult.accessTokenScope, tokenSummary.scope);
        }
      }
    }

    // A client-requested `expires_in` (or a callback-supplied `accessTokenTTL`) may be
    // below KV's 60-second minimum even when the subject token has ample life remaining.
    // Reject rather than attempting an unstorable write that KV would reject with a 400.
    if (!isValidAccessTokenTTL(accessTokenTTL)) {
      throw new OAuthError('invalid_request', {
        description: 'Requested token lifetime must be at least 60 seconds',
        internal: { category: 'token-exchange-grant', reason: 'requested_ttl_too_short' },
      });
    }

    // Create and store access token
    const newAccessToken = await this.createAccessToken({
      userId: tokenSummary.userId,
      grantId: tokenSummary.grantId,
      // RFC 8693: the token is issued to the client that asked for it; it still lives on the subject's grant.
      clientId: clientInfo.clientId,
      scope: tokenScopes,
      encryptedProps: encryptedAccessTokenProps,
      encryptionKey: accessTokenEncryptionKey,
      expiresIn: accessTokenTTL,
      audience: newAudience,
      env,
    });

    // Build the response per RFC 8693
    const tokenResponse: TokenResponse & { issued_token_type?: string } = {
      access_token: newAccessToken,
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      token_type: 'bearer',
      expires_in: accessTokenTTL,
      scope: tokenScopes.join(' '),
      resource: newAudience,
    };

    return tokenResponse;
  }

  /**
   * Handles OAuth 2.0 token exchange requests (RFC 8693)
   * Exchanges an existing access token for a new one with modified characteristics
   * @param body - The parsed request body
   * @param clientInfo - The authenticated client information
   * @param env - Cloudflare Worker environment variables
   * @returns Response with new token data or error
   */
  private async handleTokenExchangeGrant(body: any, clientInfo: ClientInfo, env: Env & ProviderEnv): Promise<Response> {
    const subjectToken = body.subject_token;
    const subjectTokenType = body.subject_token_type;
    const requestedTokenType = body.requested_token_type || 'urn:ietf:params:oauth:token-type:access_token';
    const requestedScope = body.scope;
    const requestedResource = body.resource;

    // Validate required parameters
    if (!subjectToken) {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'subject_token is required' },
        { category: 'token-exchange-grant', reason: 'subject_token_missing' }
      );
    }

    if (!subjectTokenType) {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'subject_token_type is required' },
        { category: 'token-exchange-grant', reason: 'subject_token_type_missing' }
      );
    }

    // Only support access token as subject token type
    if (subjectTokenType !== 'urn:ietf:params:oauth:token-type:access_token') {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Only access_token subject_token_type is supported',
        },
        { category: 'token-exchange-grant', reason: 'subject_token_type_unsupported' }
      );
    }

    // Only support access token as requested token type
    if (requestedTokenType !== 'urn:ietf:params:oauth:token-type:access_token') {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Only access_token requested_token_type is supported',
        },
        { category: 'token-exchange-grant', reason: 'requested_token_type_unsupported' }
      );
    }

    // Parse requested scopes
    let requestedScopes: string[] | undefined;
    if (requestedScope) {
      if (typeof requestedScope === 'string') {
        requestedScopes = requestedScope.split(' ').filter(Boolean);
      } else if (Array.isArray(requestedScope)) {
        requestedScopes = requestedScope;
      } else {
        return this.createErrorResponse(
          'invalid_request',
          { description: 'Invalid scope parameter format' },
          { category: 'token-exchange-grant', reason: 'scope_malformed' }
        );
      }
    }

    // Parse expires_in
    let expiresIn: number | undefined;
    if (body.expires_in !== undefined) {
      const requestedTTL = parseInt(body.expires_in, 10);
      if (isNaN(requestedTTL) || requestedTTL <= 0) {
        return this.createErrorResponse(
          'invalid_request',
          { description: 'Invalid expires_in parameter' },
          { category: 'token-exchange-grant', reason: 'expires_in_invalid' }
        );
      }
      expiresIn = requestedTTL;
    }

    // Perform the token exchange
    try {
      const tokenResponse = await this.exchangeToken(
        subjectToken,
        requestedScopes,
        requestedResource,
        expiresIn,
        clientInfo,
        env
      );

      // RFC 6749 §5.1 — responses containing tokens must not be cached.
      return new Response(JSON.stringify(tokenResponse), {
        headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
      });
    } catch (error) {
      // Convert OAuth errors into structured `/token` error responses,
      // preserving status, description, and headers. Anything else (e.g.
      // an unexpected runtime error from a callback) is re-thrown so it
      // surfaces as `500 Internal Server Error` and stays visible.
      const response = this.createOAuthErrorResponse(error);
      if (response) return response;
      throw error;
    }
  }

  /**
   * Handles the MCP Enterprise-Managed Authorization JWT-bearer grant.
   *
   * Acts as a thin shell around `runEmaPipeline`: gate non-EMA traffic, run
   * the pipeline, translate the typed `EmaValidationError` Result back to a
   * standard OAuth wire response. All validation logic lives in pure
   * functions in `src/ema/`.
   */
  private async handleJwtBearerGrant(
    body: any,
    clientInfo: ClientInfo,
    clientAuthMethod: string,
    env: Env & ProviderEnv,
    requestUrl: URL,
    request: Request
  ): Promise<Response> {
    const enterpriseOptions = this.options.enterpriseManagedAuthorization;
    if (!enterpriseOptions) {
      return this.createErrorResponse(
        'unsupported_grant_type',
        { description: 'Grant type not supported' },
        { category: 'enterprise-managed-authorization', reason: 'grant_disabled' }
      );
    }

    // By default the EMA grant requires client authentication (per the MCP
    // enterprise-managed-authorization draft). Deployers can opt in to also
    // accepting public clients (e.g. CIMD clients that send no credential)
    // via `allowPublicClients`. In that case trust rests on the
    // signature-verified, short-lived, single-use ID-JAG assertion rather than
    // on a client credential. A CIMD client that may use either `none` or
    // `private_key_jwt` is judged by what this request presented.
    if (clientAuthMethod === 'none' && !enterpriseOptions.allowPublicClients) {
      return this.createErrorResponse(
        'invalid_client',
        {
          description: 'Enterprise-managed authorization requires client authentication',
          statusCode: 401,
        },
        { category: 'enterprise-managed-authorization', reason: 'client_authentication_required' }
      );
    }

    const result = await this.runEmaPipeline({ body, clientInfo, env, requestUrl, request, enterpriseOptions });

    if (!result.ok) {
      const wire = emaErrorToWire(result.error);
      return this.createErrorResponse(
        wire.code,
        { description: wire.message },
        { category: 'enterprise-managed-authorization', reason: result.error.reason, detail: result.error }
      );
    }

    // RFC 6749 §5.1 — responses containing tokens must not be cached.
    return new Response(JSON.stringify(result.value), {
      headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
    });
  }

  /**
   * Runs the full EMA token-request pipeline as a chain of pure validators
   * and adapter calls. Each step short-circuits on the first failure.
   *
   * Sequence:
   *   parse → validate header → trust issuer → fetch JWKS → select key →
   *   verify signature → validate claims → record jti → parse scope →
   *   run mapper → validate mapper result → compute TTL → mint token.
   */
  private async runEmaPipeline(args: {
    body: any;
    clientInfo: ClientInfo;
    env: Env & ProviderEnv;
    requestUrl: URL;
    request: Request;
    enterpriseOptions: EmaOptions<Env>;
  }): Promise<Result<TokenResponse, EmaValidationError>> {
    const { body, clientInfo, env, requestUrl, request, enterpriseOptions } = args;
    const { jwksProvider, jtiStore } = this;
    // Unreachable: handleJwtBearerGrant short-circuits when enterpriseOptions is absent.
    if (!jwksProvider || !jtiStore) {
      throw new Error('EMA pipeline invoked without configured adapters');
    }
    // An explicit `resource` parameter is validated before the assertion is parsed, so a bad
    // one is reported as invalid_target whatever the assertion holds.
    const requestedResource = body.resource === undefined ? undefined : this.resolveNewTokenResource(body.resource);
    const now = Math.floor(Date.now() / 1000);
    const clockSkewSeconds = enterpriseOptions.clockSkewSeconds ?? EMA_DEFAULT_CLOCK_SKEW_SECONDS;

    const parsed = parseIdJag(body.assertion, EMA_MAX_JWT_BYTES);
    if (!parsed.ok) return parsed;

    const header = validateIdJagHeader(parsed.value.header, EMA_ID_JAG_JWT_TYPE, EMA_SUPPORTED_JWT_ALGORITHMS);
    if (!header.ok) return header;
    const alg = header.value.alg as EmaSupportedAlg;

    const trustedIssuer = await resolveTrustedIssuer({
      iss: parsed.value.rawClaims.iss,
      alg,
      resolver: enterpriseOptions.trustedIssuers,
      env,
      request,
      clientInfo,
    });
    if (!trustedIssuer.ok) return trustedIssuer;

    // Checked before any JWKS fetch: an issuer that allows ML-DSA on a Worker without the
    // compatibility flag is a deployment problem, reported under its own reason.
    if (!isJwtAlgorithmAvailable(alg)) return err({ reason: 'alg_unavailable', alg });

    const verified = await this.verifyAssertionSignature({
      parsed: parsed.value,
      header: header.value,
      trustedIssuer: trustedIssuer.value,
      jwksProvider,
      now,
    });
    if (!verified.ok) return verified;

    // The issued token must be audience-restricted to the resource the ID-JAG names (MCP EMA
    // §5.1), and a client may omit the request parameter. Resolved only once the signature and
    // the assertion's own claims verify, so a forged assertion can't probe configured resources
    // and an expired or wrong-audience assertion fails `invalid_grant` rather than `invalid_target`.
    const claims = validateIdJagClaims({
      rawClaims: parsed.value.rawClaims,
      trustedIssuer: trustedIssuer.value,
      expectedAudience: trustedIssuer.value.audience ?? this.getAuthorizationServerIssuer(requestUrl),
      clientId: clientInfo.clientId,
      configuredResource: requestedResource ?? ((claimResources) => this.resolveEmaClaimResource(claimResources)),
      // The signed resource claim must always match the configured canonical
      // identifier exactly.
      now,
      clockSkewSeconds,
      maxAssertionLifetimeSeconds:
        enterpriseOptions.maxAssertionLifetimeSeconds ?? EMA_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS,
    });
    if (!claims.ok) return claims;
    const configuredResource = claims.value.configuredResource;
    if (claims.value.ignoredClaims.length > 0) {
      // Names only: claim values can carry personal data.
      console.warn(
        `Enterprise-managed authorization: ignored malformed ID-JAG claims from ${claims.value.claims.iss}: ` +
          `${claims.value.ignoredClaims.join(', ')}. The token was issued without them; ask the IdP to send ` +
          'the types the ID-JAG specification defines.'
      );
    }

    const parsedScope = parseEmaScopeParam(body.scope, claims.value.assertionScopes);
    if (!parsedScope.ok) return parsedScope;
    // Like an interactive grant, an EMA grant carries only scopes this server supports.
    const requestedScope = { ...parsedScope, value: this.limitToSupportedScopes(parsedScope.value) };
    // A request that names scopes and can get none of them fails invalid_scope, as an
    // authorization-code or refresh request does. Checked before the replay marker, so the
    // client can retry the same assertion with a scope it can have.
    const named = parseEmaScopeParam(body.scope, []);
    if (named.ok && named.value.length > 0 && requestedScope.value.length === 0) {
      return err({ reason: 'scope_not_granted', requested: named.value });
    }

    // Fresh clock read so the JTI KV TTL reflects the assertion's remaining
    // lifetime at the moment of write, not at pipeline start (JWKS fetch
    // already burned several ms; mapper hasn't run yet).
    const markNow = Math.floor(Date.now() / 1000);
    const replay = await jtiStore.markUsed({
      issuer: claims.value.claims.iss,
      jti: claims.value.claims.jti,
      // The assertion stays acceptable for the clock skew past exp, so its marker must too.
      exp: claims.value.claims.exp + clockSkewSeconds,
      now: markNow,
      env,
    });
    if (!replay.ok) return replay;

    let mapperOutput: unknown;
    try {
      mapperOutput = await enterpriseOptions.mapClaims({
        claims: claims.value.claims,
        clientInfo,
        resource: configuredResource,
        requestedScope: requestedScope.value,
        request: args.request,
        env,
      });
    } catch {
      return err({ reason: 'mapper_threw' });
    }
    const mapped = validateEmaMapperResult(mapperOutput);
    if (!mapped.ok) return mapped;

    // Fresh clock read so both the TTL TOCTOU guard and the grant `createdAt`
    // reflect post-mapper time — the pipeline-start `now` is stale by the
    // time we reach this point (JWKS fetch + mapper invocation may take
    // hundreds of ms).
    const issueNow = Math.floor(Date.now() / 1000);
    const ttl = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: this.options.accessTokenTTL ?? DEFAULT_ACCESS_TOKEN_TTL,
      assertionExp: claims.value.claims.exp,
      mapperTtl: mapped.value.accessTokenTTL,
      now: issueNow,
      clockSkewSeconds,
      minTtlSeconds: KV_MIN_EXPIRATION_TTL_SECONDS,
    });
    if (!ttl.ok) return ttl;

    const issued = await this.issueEmaAccessToken({
      clientId: clientInfo.clientId,
      userId: mapped.value.userId,
      mapperScope: mapped.value.scope,
      mapperProps: mapped.value.props,
      mapperMetadata: mapped.value.metadata,
      assertionScopes: claims.value.assertionScopes,
      resource: configuredResource,
      accessTokenTTLSeconds: ttl.value,
      env,
      now: issueNow,
    });

    // After the grant and token are stored, before the client sees the token. A throw propagates
    // as an unexpected error (500): the stored token is never returned and expires with its TTL,
    // so a deployer whose audit write fails hands out nothing.
    if (enterpriseOptions.onTokenIssued) {
      try {
        await enterpriseOptions.onTokenIssued({
          claims: claims.value.claims,
          clientInfo,
          userId: mapped.value.userId,
          grantId: issued.grantId,
          resource: configuredResource,
          scope: issued.scope,
          expiresIn: ttl.value,
          request,
          env,
        });
      } catch (error) {
        // The token endpoint turns an OAuthError into an error response. From this hook it would
        // be a 400 for a failure the client didn't cause, so it propagates like any other throw.
        if (error instanceof OAuthError) {
          const wrapped = new Error(`enterpriseManagedAuthorization.onTokenIssued threw: ${error.message}`);
          // Set by hand: the library targets ES2021, before `new Error(message, { cause })`.
          (wrapped as Error & { cause?: unknown }).cause = error;
          throw wrapped;
        }
        throw error;
      }

      // `expires_in` counts from the response (RFC 6749 §5.1), and the token's expiry was fixed
      // when it was stored, before the hook ran.
      const remaining = issueNow + ttl.value - Math.floor(Date.now() / 1000);
      if (remaining <= 0) {
        throw new Error('enterpriseManagedAuthorization.onTokenIssued outlasted the access token it was given');
      }
      return ok({ ...issued.response, expires_in: remaining });
    }

    return ok(issued.response);
  }

  /**
   * Verifies the ID-JAG signature against the trusted issuer's JWKS. A missing key, or a key
   * that no longer verifies, may mean the IdP rotated keys since the set was cached (possibly
   * reusing a `kid`), so it force-refreshes once. The fetcher's cool-down bounds how often a
   * stream of bad assertions can make this server fetch the IdP's JWKS.
   */
  private async verifyAssertionSignature(args: {
    parsed: { header: Record<string, unknown>; signingInput: Uint8Array; signature: Uint8Array };
    header: { alg: string; kid?: string };
    trustedIssuer: EmaTrustedIssuer;
    jwksProvider: EmaJwksProvider;
    now: number;
  }): Promise<Result<void, EmaValidationError>> {
    const alg = args.header.alg as EmaSupportedAlg;
    const { jwksProvider } = args;

    const verifyWith = async (jwks: JsonWebKeySet): Promise<Result<void, EmaValidationError>> => {
      const jwk = selectJwk(jwks, alg, args.header.kid);
      if (!jwk.ok) return jwk;
      const verified = await verifyIdJagSignature({
        alg,
        jwk: jwk.value,
        signingInput: args.parsed.signingInput,
        signature: args.parsed.signature,
      });
      return verified ? ok(undefined) : err({ reason: 'signature_failed' });
    };

    const initialJwks = await jwksProvider.fetch(args.trustedIssuer, { forceRefresh: false, now: args.now });
    if (!initialJwks.ok) return initialJwks;
    const initial = await verifyWith(initialJwks.value);
    if (initial.ok) return initial;

    const refreshed = await jwksProvider.fetch(args.trustedIssuer, { forceRefresh: true, now: args.now });
    if (!refreshed.ok) return refreshed;
    // The cool-down hands back the same cached set; verifying it again would only repeat the failure.
    if (refreshed.value === initialJwks.value) return initial;
    return verifyWith(refreshed.value);
  }

  /**
   * Picks the configured resource an ID-JAG's verified `resource` claim names when the request
   * omits `resource`. A claim naming several configured resources throws `invalid_target`, even
   * when one of them is the default: the client has to say which it wants. With no claim, or one
   * naming no configured resource, it falls back to the default resource, which throws
   * `invalid_target` when there is none.
   *
   * Entries match exactly, as `validateIdJagClaims` will require. The looser lookup a client's
   * `resource` parameter gets, which also maps a URL with extra query parameters to the resource
   * covering it, would count entries the validator then refuses.
   */
  private resolveEmaClaimResource(claimResources: string[] | undefined): string {
    const named = new Set<string>();
    for (const entry of claimResources ?? []) {
      const configured = this.findConfiguredResource(entry);
      if (configured) named.add(configured);
    }
    if (named.size === 1) return [...named][0];
    if (named.size > 1) {
      throw new OAuthError('invalid_target', {
        description: 'The assertion names several resources; the resource parameter must choose one',
        internal: { category: 'resource-indicator', reason: 'resource_ambiguous' },
      });
    }
    return this.resolveNewTokenResource(undefined);
  }

  /**
   * Mints the access token for an authorized EMA request.
   *
   * Uses the same grant + access-token machinery as the authorization-code
   * grant: encrypt the props, persist the grant under `grant:userId:grantId`,
   * and create an opaque access token bound to the resource as audience.
   */
  private async issueEmaAccessToken(args: {
    clientId: string;
    userId: string;
    mapperScope: string[];
    mapperProps: unknown;
    mapperMetadata: unknown;
    assertionScopes: string[];
    resource: string;
    accessTokenTTLSeconds: number;
    env: Env & ProviderEnv;
    now: number;
  }): Promise<{ grantId: string; scope: string[]; response: TokenResponse }> {
    // Defense-in-depth downscope: the mapper's output is filtered through the
    // assertion's scope claim (when present) so that a mapper returning an
    // out-of-band `admin` scope cannot escalate beyond what the IdP authorized.
    // `parseEmaScopeParam` already downscoped the *requested* scope before
    // the mapper saw it; this is the second layer that bounds the *mapper's*
    // output too. When the assertion carries no scope claim, the mapper has
    // full discretion (no ceiling to enforce).
    // `scopesSupported` is the outer ceiling either way, so a mapper can't mint a scope the
    // authorization server would never approve interactively.
    const tokenScopes = this.limitToSupportedScopes(
      args.assertionScopes.length > 0 ? this.downscope(args.mapperScope, args.assertionScopes) : args.mapperScope
    );

    const grantId = generateRandomString(16);
    const { encryptedData, key: encryptionKey } = await encryptProps(args.mapperProps);
    const grant: Grant = {
      id: grantId,
      clientId: args.clientId,
      userId: args.userId,
      scope: tokenScopes,
      metadata: args.mapperMetadata ?? null,
      encryptedProps: encryptedData,
      createdAt: args.now,
      expiresAt: args.now + args.accessTokenTTLSeconds,
      resource: args.resource,
    };
    await this.saveGrantWithTTL(args.env, `grant:${args.userId}:${grantId}`, grant, args.now);

    const accessToken = await this.createAccessToken({
      userId: args.userId,
      grantId,
      clientId: args.clientId,
      scope: tokenScopes,
      encryptedProps: encryptedData,
      encryptionKey,
      expiresIn: args.accessTokenTTLSeconds,
      audience: args.resource,
      env: args.env,
    });

    return {
      grantId,
      scope: tokenScopes,
      response: {
        access_token: accessToken,
        token_type: 'bearer',
        expires_in: args.accessTokenTTLSeconds,
        scope: tokenScopes.join(' '),
        resource: args.resource,
      },
    };
  }

  /**
   * Whether a token request that presented no client is a Workload Authorization Grant.
   * An ID-JAG still needs its client, so a client-less one keeps getting "Client ID is required".
   */
  private isClientlessWorkloadGrant(body: any): boolean {
    return (
      !!this.options.workloadAuthorizationGrant &&
      body.grant_type === GrantType.JWT_BEARER &&
      peekAssertionJwtType(body.assertion, EMA_MAX_JWT_BYTES) !== EMA_ID_JAG_JWT_TYPE
    );
  }

  /**
   * Chooses the pipeline for a jwt-bearer grant from a client. ID-JAG and WAG share the grant
   * type, so the assertion's unverified `typ` picks one; each pipeline then enforces its own
   * `typ` and signature, and a WAG issuer must not use `oauth-wag+jwt` for any other JWT (draft §5.1).
   */
  private routesToWorkloadGrant(assertion: unknown): boolean {
    if (!this.options.workloadAuthorizationGrant) return false;
    if (!this.options.enterpriseManagedAuthorization) return true;
    return peekAssertionJwtType(assertion, EMA_MAX_JWT_BYTES) !== EMA_ID_JAG_JWT_TYPE;
  }

  /**
   * Handles a Workload Authorization Grant that presented no client, with the same resource
   * check and `OAuthError` handling `handleTokenRequest` gives every other grant.
   */
  private async handleClientlessTokenRequest(
    body: any,
    env: Env & ProviderEnv,
    requestUrl: URL,
    request: Request
  ): Promise<Response> {
    try {
      this.validateTokenRequestResourceIndicator(body.resource);
      return await this.handleWagGrant(body, env, requestUrl, request);
    } catch (error) {
      const response = this.createOAuthErrorResponse(error);
      if (response) return response;
      throw error;
    }
  }

  /**
   * Handles the Workload Authorization Grant (draft-carleton-workload-authz-grant).
   *
   * A thin shell around `runWagPipeline`, like `handleJwtBearerGrant` is for ID-JAG: run the
   * pipeline and turn its typed failure into a standard OAuth response. The validation logic
   * lives in pure functions in `src/wag/`.
   */
  private async handleWagGrant(
    body: any,
    env: Env & ProviderEnv,
    requestUrl: URL,
    request: Request
  ): Promise<Response> {
    const wagOptions = this.options.workloadAuthorizationGrant;
    // Unreachable: requests reach this handler only when WAG is configured.
    if (!wagOptions) {
      throw new Error('Workload Authorization Grant handled without workloadAuthorizationGrant options');
    }

    const result = await this.runWagPipeline({ body, env, requestUrl, request, wagOptions });
    if (!result.ok) {
      const wire = wagErrorToWire(result.error);
      return this.createErrorResponse(
        wire.code,
        { description: wire.message },
        { category: 'workload-authorization-grant', reason: result.error.reason, detail: result.error }
      );
    }

    // RFC 6749 §5.1 — responses containing tokens must not be cached.
    return new Response(JSON.stringify(result.value), {
      headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
    });
  }

  /**
   * Runs the WAG token-request pipeline (draft §6.1). Each step stops at the first failure:
   *
   *   parse → header → registrations for `iss` → match exactly one → typ → keys →
   *   signature → claims → record jti → scope → mapper → TTL → mint (no refresh token).
   */
  private async runWagPipeline(args: {
    body: any;
    env: Env & ProviderEnv;
    requestUrl: URL;
    request: Request;
    wagOptions: WagOptions<Env>;
  }): Promise<Result<TokenResponse, WagValidationError>> {
    const { body, env, requestUrl, request, wagOptions } = args;
    const { wagKeyResolver, wagJtiStore } = this;
    // Unreachable: both are constructed whenever WAG is configured.
    if (!wagKeyResolver || !wagJtiStore) {
      throw new Error('WAG pipeline invoked without configured adapters');
    }
    const resource = this.resolveNewTokenResource(body.resource);
    const now = Math.floor(Date.now() / 1000);
    const clockSkewSeconds = wagOptions.clockSkewSeconds ?? EMA_DEFAULT_CLOCK_SKEW_SECONDS;

    const parsed = parseIdJag(body.assertion, EMA_MAX_JWT_BYTES);
    if (!parsed.ok) return parsed;

    const header = validateWagHeader(parsed.value.header);
    if (!header.ok) return header;

    // The unverified `iss` only chooses which registrations, and so which keys, to try.
    const iss = parsed.value.rawClaims.iss;
    if (typeof iss !== 'string' || iss.length === 0) return err({ reason: 'invalid_claim', claim: 'iss' });
    let registrations: readonly WagRegistration[] | null;
    try {
      registrations = await wagOptions.trustedIssuers({ iss, env, request });
    } catch (cause) {
      return err({ reason: 'resolver_threw', iss, cause });
    }
    const registration = matchWagRegistration({
      iss,
      rawClaims: parsed.value.rawClaims,
      registrations: Array.isArray(registrations) ? registrations : [],
      alg: header.value.alg,
    });
    if (!registration.ok) return registration;
    if (!acceptsWagJwtType(registration.value, header.value.typ)) {
      return err({ reason: 'invalid_typ', got: header.value.typ });
    }

    const verified = await this.verifyWagSignature({
      parsed: parsed.value,
      header: header.value,
      registration: registration.value,
      keyResolver: wagKeyResolver,
      now,
    });
    if (!verified.ok) return verified;

    const validated = validateWagClaims({
      rawClaims: parsed.value.rawClaims,
      registration: registration.value,
      // Draft §5.1: the issuer identifier MUST be accepted; the token endpoint URL MAY be.
      expectedAudiences: [
        this.getAuthorizationServerIssuer(requestUrl),
        this.getFullEndpointUrl(this.options.tokenEndpoint, requestUrl),
      ],
      now,
      clockSkewSeconds,
      maxAssertionLifetimeSeconds: wagOptions.maxAssertionLifetimeSeconds ?? WAG_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS,
    });
    if (!validated.ok) return validated;
    const { claims, assertionScopes } = validated.value;

    const replay = await wagJtiStore.markUsed({
      issuer: wagReplayScope(registration.value),
      jti: claims.jti,
      // The grant stays acceptable for the clock skew past `exp`, so its marker must too. Rounded
      // up: `exp` may carry a fraction, and the marker's lifetime is whole seconds.
      exp: Math.ceil(claims.exp + clockSkewSeconds),
      now: Math.floor(Date.now() / 1000),
      env,
    });
    if (!replay.ok) return replay;

    const requestedScope = parseEmaScopeParam(body.scope, assertionScopes);
    if (!requestedScope.ok) return requestedScope;

    const agent = await deriveWagAgent(claims, registration.value);
    let mapperOutput: unknown;
    try {
      mapperOutput = await wagOptions.mapClaims({
        agent,
        registration: registration.value,
        claims,
        resource,
        requestedScope: requestedScope.value,
        request,
        env,
      });
    } catch (error) {
      // An OAuthError is the deployer choosing the response (`invalid_scope`, say);
      // the token endpoint's handler turns it into one, reported under this grant's category.
      if (error instanceof OAuthError) {
        throw error.options.internal
          ? error
          : new OAuthError(error.code, {
              ...error.options,
              internal: { category: 'workload-authorization-grant', reason: 'mapper_oauth_error', detail: error },
            });
      }
      return err({ reason: 'mapper_threw', cause: error });
    }
    const mapped = validateWagMapperResult(mapperOutput);
    if (!mapped.ok) return mapped;

    const issueNow = Math.floor(Date.now() / 1000);
    const ttl = computeEmaAccessTokenTTL({
      configuredDefaultSeconds: wagOptions.accessTokenTTL ?? WAG_DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
      // The claim check accepted `exp` within the clock skew; apply the same allowance here.
      assertionExp: claims.exp + clockSkewSeconds,
      mapperTtl: mapped.value.accessTokenTTL,
      now: issueNow,
      minTtlSeconds: KV_MIN_EXPIRATION_TTL_SECONDS,
    });
    if (!ttl.ok) return ttl;
    // Whatever lifetime was configured or mapped, the token ends within five minutes of its grant.
    const accessTokenTTLSeconds = capWagAccessTokenTTL({
      ttl: ttl.value,
      assertionExp: claims.exp,
      now: issueNow,
      minTtlSeconds: KV_MIN_EXPIRATION_TTL_SECONDS,
    });

    return ok(
      await this.issueEmaAccessToken({
        clientId: WAG_CLIENT_ID,
        userId: agent.userId,
        mapperScope: mapped.value.scope,
        mapperProps: mapped.value.props,
        mapperMetadata: mapped.value.metadata ?? {
          workloadAuthorizationGrant: { issuer: agent.issuer, tenant: agent.tenant, subject: agent.subject },
        },
        assertionScopes,
        resource,
        accessTokenTTLSeconds,
        env,
        now: issueNow,
      })
    );
  }

  /**
   * Verifies a WAG's signature with its registration's keys, refreshing fetched keys once on an
   * unknown `kid` to follow rotation. Keys given inline are used as they are.
   */
  private async verifyWagSignature(args: {
    parsed: { signingInput: Uint8Array; signature: Uint8Array };
    header: { alg: EmaSupportedAlg; kid?: string };
    registration: WagRegistration;
    keyResolver: WagKeyResolver;
    now: number;
  }): Promise<Result<void, WagValidationError>> {
    const { alg, kid } = args.header;
    const initial = await args.keyResolver.resolve(args.registration, { forceRefresh: false, now: args.now });
    if (!initial.ok) return initial;

    let jwk = selectJwk(initial.value, alg, kid);
    if (!jwk.ok && kid && !args.registration.jwks) {
      const refreshed = await args.keyResolver.resolve(args.registration, { forceRefresh: true, now: args.now });
      if (!refreshed.ok) return refreshed;
      jwk = selectJwk(refreshed.value, alg, kid);
    }
    if (!jwk.ok) return jwk;

    const valid = await verifyIdJagSignature({
      alg,
      jwk: jwk.value,
      signingInput: args.parsed.signingInput,
      signature: args.parsed.signature,
    });
    return valid ? ok(undefined) : err({ reason: 'signature_failed' });
  }

  /**
   * Handles an RFC 7009 revocation request from an authenticated client.
   * - Access tokens: Revokes only the specific token
   * - Refresh tokens: Revokes the entire grant (access + refresh tokens)
   * Per RFC 7009 §2.1, the server MUST verify the token was issued to the client making the request.
   * @param body - The parsed request body containing token parameter
   * @param clientInfo - The authenticated client information
   * @param env - Cloudflare Worker environment variables
   * @returns Response confirming revocation or error
   */
  private async revokeToken(body: any, clientInfo: ClientInfo, env: Env & ProviderEnv): Promise<Response> {
    const token = body.token;
    const tokenTypeHint = body.token_type_hint;

    if (!token) {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'Token parameter is required' },
        { category: 'token-revocation', reason: 'token_missing' }
      );
    }
    const tokenParts = token.split(':');
    if (tokenParts.length !== 3) {
      return new Response('', { status: 200 });
    }

    const [userId, grantId, _] = tokenParts;
    const tokenId = await generateTokenId(token);

    // Use token_type_hint to check the hinted type first (RFC 7009 §2.1).
    // Both paths verify client ownership before revoking (RFC 7009 §2.1).
    if (tokenTypeHint === 'refresh_token') {
      if (await this.revokeRefreshIfOwned(tokenId, userId, grantId, clientInfo, env)) {
        return new Response('', { status: 200 });
      }
      if (await this.revokeAccessIfOwned(tokenId, userId, grantId, clientInfo, env)) {
        return new Response('', { status: 200 });
      }
    } else {
      // Default and unknown hints: access token first (matches hint=access_token or no hint).
      if (await this.revokeAccessIfOwned(tokenId, userId, grantId, clientInfo, env)) {
        return new Response('', { status: 200 });
      }
      if (await this.revokeRefreshIfOwned(tokenId, userId, grantId, clientInfo, env)) {
        return new Response('', { status: 200 });
      }
    }
    return new Response('', { status: 200 });
  }

  /** Revoke an access token if it exists and belongs to the requesting client. */
  private async revokeAccessIfOwned(
    tokenId: string,
    userId: string,
    grantId: string,
    clientInfo: ClientInfo,
    env: Env & ProviderEnv
  ): Promise<boolean> {
    const tokenData: Token | null = await env.OAUTH_KV.get(`token:${userId}:${grantId}:${tokenId}`, { type: 'json' });
    if (!tokenData) return false;

    const tokenClientId = tokenData.grant?.clientId;
    if (tokenClientId !== undefined) {
      if (tokenClientId !== clientInfo.clientId) return false;
    } else {
      // Backward compatibility for token records written before access tokens
      // denormalized grant.clientId. Verify ownership from the backing grant.
      const grantData: Grant | null = await env.OAUTH_KV.get(`grant:${userId}:${grantId}`, { type: 'json' });
      if (grantData?.clientId !== clientInfo.clientId) return false;
    }

    await this.revokeSpecificAccessToken(tokenId, userId, grantId, env);
    return true;
  }

  /** Revoke a refresh token (and its grant) if it exists and belongs to the requesting client. */
  private async revokeRefreshIfOwned(
    tokenId: string,
    userId: string,
    grantId: string,
    clientInfo: ClientInfo,
    env: Env & ProviderEnv
  ): Promise<boolean> {
    const grantData: Grant | null = await env.OAUTH_KV.get(`grant:${userId}:${grantId}`, { type: 'json' });
    if (!grantData) return false;
    const isRefreshToken = grantData.refreshTokenId === tokenId || grantData.previousRefreshTokenId === tokenId;
    if (!isRefreshToken) return false;
    if (grantData.clientId !== clientInfo.clientId) return false;
    await this.createOAuthHelpers(env).revokeGrant(grantId, userId);
    return true;
  }

  /**
   * Revokes a specific access token without affecting the refresh token
   * @param tokenId - The hashed token ID
   * @param userId - The user ID extracted from the token
   * @param grantId - The grant ID extracted from the token
   * @param env - Cloudflare Worker environment variables
   */
  private async revokeSpecificAccessToken(
    tokenId: string,
    userId: string,
    grantId: string,
    env: Env & ProviderEnv
  ): Promise<void> {
    const tokenKey = `token:${userId}:${grantId}:${tokenId}`;
    await env.OAUTH_KV.delete(tokenKey);
  }

  /**
   * Handles the dynamic client registration endpoint (RFC 7591)
   * @param request - The HTTP request
   * @param env - Cloudflare Worker environment variables
   * @returns Response with client registration data or error
   */
  private async handleClientRegistration(request: Request, env: Env & ProviderEnv): Promise<Response> {
    if (!this.options.clientRegistrationEndpoint) {
      return this.createErrorResponse(
        'not_implemented',
        {
          description: 'Client registration is not enabled',
          statusCode: 501,
        },
        { category: 'client-registration', reason: 'registration_disabled' }
      );
    }

    // Check method
    if (request.method !== 'POST') {
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Method not allowed',
          statusCode: 405,
          headers: { Allow: 'POST, OPTIONS' },
        },
        { category: 'client-registration', reason: 'method_not_allowed' }
      );
    }

    // Check content length to ensure it's not too large (1 MiB limit)
    const contentLength = parseInt(request.headers.get('Content-Length') || '0', 10);
    if (contentLength > 1048576) {
      // 1 MiB = 1048576 bytes
      return this.createErrorResponse(
        'invalid_request',
        {
          description: 'Request payload too large, must be under 1 MiB',
          statusCode: 413,
        },
        { category: 'client-registration', reason: 'declared_payload_too_large' }
      );
    }

    // Clone before reading the body so a downstream clientRegistrationCallback
    // can still consume it (e.g. to verify a signature over the raw bytes).
    const callbackRequest = request.clone();

    // Parse client metadata with a size limitation. JSON syntax errors are
    // invalid_request; the typed metadata resolver reports invalid shapes as
    // invalid_client_metadata.
    let parsedJson: unknown;
    try {
      // Content-Length is only a claim, and a chunked body has none: stop reading at the limit.
      const text = await readTextWithLimit(request, 1048576);
      if (text === undefined) {
        // Cancel the clone's branch too: the request stream is torn down only once both are.
        callbackRequest.body?.cancel().catch(() => undefined);
        return this.createErrorResponse(
          'invalid_request',
          {
            description: 'Request payload too large, must be under 1 MiB',
            statusCode: 413,
          },
          { category: 'client-registration', reason: 'payload_too_large' }
        );
      }
      parsedJson = JSON.parse(text);
    } catch {
      return this.createErrorResponse(
        'invalid_request',
        { description: 'Invalid JSON payload', statusCode: 400 },
        { category: 'client-registration', reason: 'json_malformed' }
      );
    }

    let clientMetadata: Record<string, unknown> | undefined;
    let metadata: ResolvedDynamicClientRegistrationMetadata;
    try {
      clientMetadata = requireJsonObject(parsedJson);
      // With public registration disallowed, `none` isn't on offer: a client that also supports a
      // secret method is registered with one, and a client that supports only `none` is refused.
      const capabilities = this.options.disallowPublicClientRegistration
        ? {
            ...this.serverCapabilities,
            tokenEndpointAuthMethods: this.serverCapabilities.tokenEndpointAuthMethods.filter(
              (method) => method !== 'none'
            ),
          }
        : this.serverCapabilities;
      metadata = resolveDynamicClientRegistrationMetadata(clientMetadata, capabilities);
    } catch (error) {
      if (
        this.options.disallowPublicClientRegistration &&
        wouldRegisterPublicClient(clientMetadata, this.serverCapabilities)
      ) {
        return this.createErrorResponse(
          'invalid_client_metadata',
          { description: 'Public client registration is not allowed' },
          { category: 'client-registration', reason: 'public_client_forbidden' }
        );
      }
      return this.createErrorResponse(
        'invalid_client_metadata',
        {
          description: error instanceof Error ? error.message : 'Invalid client metadata',
        },
        { category: 'client-registration', reason: 'metadata_invalid', detail: error }
      );
    }

    const authMethod = metadata.tokenEndpointAuthMethod;
    const isPublicClient = authMethod === 'none';

    const clientId = generateRandomString(16);
    let clientSecret: string | undefined;
    let hashedSecret: string | undefined;
    if (!isPublicClient) {
      clientSecret = generateRandomString(32);
      hashedSecret = await hashSecret(clientSecret);
    }

    const clientInfo: StoredClientInfo = {
      clientId,
      redirectUris: metadata.redirectUris,
      clientName: metadata.clientName,
      logoUri: metadata.logoUri,
      clientUri: metadata.clientUri,
      policyUri: metadata.policyUri,
      tosUri: metadata.tosUri,
      jwksUri: metadata.jwksUri,
      i18n: metadata.i18n,
      contacts: metadata.contacts,
      grantTypes: metadata.grantTypes,
      responseTypes: metadata.responseTypes,
      registrationDate: Math.floor(Date.now() / 1000),
      tokenEndpointAuthMethod: authMethod,
      ...(metadata.authMethodExplicit ? { authMethodExplicit: true as const } : {}),
      ...(!isPublicClient && hashedSecret ? { clientSecret: hashedSecret } : {}),
    };

    if (this.options.clientRegistrationCallback) {
      // Note: RFC 7591 §3.1.1 `software_statement` claims are not processed by
      // this library. If the request body includes a `software_statement` JWT,
      // the callback is responsible for verifying its signature and applying
      // its claims (which per §2 MUST take precedence over plain JSON values).
      let callbackResult;
      try {
        callbackResult = await Promise.resolve(
          this.options.clientRegistrationCallback({ clientMetadata, request: callbackRequest })
        );
      } catch (error) {
        return this.createErrorResponse(
          'server_error',
          {
            // The error itself goes to onError; its message may be internal, so it isn't sent to the client.
            description: 'Client registration callback failed',
            statusCode: 500,
          },
          { category: 'client-registration', reason: 'callback_failed', detail: error }
        );
      }

      if (callbackResult !== undefined) {
        // Default to RFC 7591 §3.2.2 — `invalid_client_metadata` / 400. Callbacks
        // rejecting for non-metadata reasons (missing IAT, policy denial) should
        // override `code` / `status` explicitly.
        return this.createErrorResponse(
          callbackResult.code || 'invalid_client_metadata',
          {
            description: callbackResult.description || 'Client registration denied',
            statusCode: callbackResult.status ?? 400,
          },
          { category: 'client-registration', reason: 'callback_denied', detail: callbackResult }
        );
      }
    }

    // Store client info with optional TTL for DCR clients
    await this.putRegisteredClient(env, clientInfo, clientInfo.registrationDate!);

    // Return client information with the original unhashed secret
    const response: Record<string, any> = {
      client_id: clientInfo.clientId,
      redirect_uris: clientInfo.redirectUris,
      client_name: clientInfo.clientName,
      logo_uri: clientInfo.logoUri,
      client_uri: clientInfo.clientUri,
      policy_uri: clientInfo.policyUri,
      tos_uri: clientInfo.tosUri,
      jwks_uri: clientInfo.jwksUri,
      contacts: clientInfo.contacts,
      grant_types: clientInfo.grantTypes,
      response_types: clientInfo.responseTypes,
      token_endpoint_auth_method: clientInfo.tokenEndpointAuthMethod,
      client_id_issued_at: clientInfo.registrationDate,
    };

    // RFC 7591 §2.2: echo internationalized variants back as top-level
    // `field#tag` members alongside their canonical counterparts. Skip any key
    // already present so a localized variant can never shadow a canonical
    // response member (i18n keys always contain `#`, but this stays correct
    // even if a future canonical field name were to include one).
    if (clientInfo.i18n) {
      for (const [key, value] of Object.entries(clientInfo.i18n)) {
        if (!(key in response)) response[key] = value;
      }
    }

    // Only include client_secret for confidential clients (RFC 7591 §3.2.1)
    if (clientSecret) {
      response.client_secret = clientSecret; // Return the original unhashed secret
      response.client_secret_expires_at =
        this.options.clientRegistrationTTL !== undefined && clientInfo.registrationDate
          ? clientInfo.registrationDate + this.options.clientRegistrationTTL
          : 0;
      response.client_secret_issued_at = clientInfo.registrationDate;
    }

    return new Response(JSON.stringify(response), {
      status: 201,
      headers: { 'Content-Type': 'application/json', ...NO_CACHE_HEADERS },
    });
  }

  /**
   * Handles API requests by validating the access token and calling the API handler
   * @param request - The HTTP request
   * @param env - Cloudflare Worker environment variables
   * @param ctx - Cloudflare Worker execution context
   * @returns Response from the API handler or error
   */
  private async handleApiRequest(
    request: Request,
    env: Env & ProviderEnv,
    ctx: ExecutionContext,
    apiRoute: NormalizedApiRoute<Env>
  ): Promise<Response> {
    const url = new URL(request.url);
    const { resourceServer } = apiRoute;
    const configuredResource = resourceServer.resourceMetadata.resource;
    const externalTokenResolver = resourceServer.resolveExternalToken;
    const resourceMetadataUrl = this.getResourceMetadataUrlForRequest(url, resourceServer);
    const challenge = (error?: string, description?: string, scopes: string[] = []) =>
      this.buildWwwAuthenticateHeader(resourceMetadataUrl, error, description, scopes, resourceServer);

    // Get access token from Authorization header
    const authHeader = request.headers.get('Authorization');

    // RFC 7235 §2.1: the authentication scheme is case-insensitive, so `bearer` and
    // `BEARER` are as valid as `Bearer`.
    const bearerMatch = authHeader ? /^Bearer[\t ]+([^\s,]+)$/i.exec(authHeader) : null;
    if (!bearerMatch) {
      // OAuth 2.1 §5.3.2: when authentication information is absent or uses an
      // unsupported scheme, challenge without an error code or description.
      return new Response(null, {
        status: 401,
        headers: {
          ...NO_CACHE_HEADERS,
          'WWW-Authenticate': challenge(),
        },
      });
    }

    const accessToken = bearerMatch[1];
    const parts = accessToken.split(':');
    const isPossiblyInternalFormat = parts.length === 3;

    let tokenData: Token | null = null;
    let userId = '';
    let grantId = '';

    // It's a token generated by workers-oauth-provider
    if (isPossiblyInternalFormat) {
      [userId, grantId] = parts;
      const id = await generateTokenId(accessToken);
      tokenData = await env.OAUTH_KV.get(`token:${userId}:${grantId}:${id}`, { type: 'json' });
    }

    // No internal token found, and either no external validator, or the token is in this provider's
    // own format: an expired or revoked token we issued (or a forgery of our format) is never an
    // external credential, so it must not be handed to resolveExternalToken or sent upstream.
    if (!tokenData && (!externalTokenResolver || isIssuedTokenFormat(accessToken))) {
      return this.createErrorResponse(
        'invalid_token',
        {
          description: 'Invalid access token',
          statusCode: 401,
          headers: {
            'WWW-Authenticate': challenge('invalid_token'),
          },
        },
        { category: 'protected-resource', reason: 'token_not_found' }
      );
    }

    // Internal token data was found in KV, so we check for expiration and set the context props
    if (tokenData) {
      const tokenAudience = this.resolveStoredTokenAudience(tokenData.audience);
      if (!isExactResource(tokenAudience, configuredResource)) {
        return this.createErrorResponse(
          'invalid_token',
          {
            description: 'Access token is not bound to the configured resource',
            statusCode: 401,
            headers: {
              'WWW-Authenticate': challenge('invalid_token'),
            },
          },
          { category: 'protected-resource', reason: 'token_audience_unbound' }
        );
      }

      // Check if token is expired (should be auto-deleted by KV TTL, but double-check)
      const now = Math.floor(Date.now() / 1000);
      if (tokenData.expiresAt < now) {
        return this.createErrorResponse(
          'invalid_token',
          {
            description: 'Access token expired',
            statusCode: 401,
            headers: {
              'WWW-Authenticate': challenge('invalid_token'),
            },
          },
          { category: 'protected-resource', reason: 'token_expired' }
        );
      }

      // Validate audience according to RFC 7519 Section 4.1.3
      // "If the principal processing the claim does not identify itself with a value in the
      // 'aud' claim when this claim is present, then the JWT MUST be rejected."
      if (tokenAudience) {
        const requestUrl = new URL(request.url);
        const resourceServer = `${requestUrl.protocol}//${requestUrl.host}${requestUrl.pathname}${requestUrl.search}`;
        const audiences = Array.isArray(tokenAudience) ? tokenAudience : [tokenAudience];

        // Check if any audience matches (RFC 3986: case-insensitive hostname comparison)
        const matches = audiences.some((aud) => audienceMatches(resourceServer, aud));
        if (!matches) {
          return this.createErrorResponse(
            'invalid_token',
            {
              description: 'Token audience does not match resource server',
              statusCode: 401,
              headers: {
                'WWW-Authenticate': challenge('invalid_token', 'Invalid audience'),
              },
            },
            { category: 'protected-resource', reason: 'audience_mismatch' }
          );
        }
      }

      // Unwrap the encryption key using the access token
      const encryptionKey = await unwrapKeyWithToken(accessToken, tokenData.wrappedEncryptionKey);

      // Decrypt the props
      const decryptedProps = await decryptProps(encryptionKey, tokenData.grant.encryptedProps);

      // Set the decrypted props and the verified token facts on the context object
      (ctx as MutableExecutionContext).props = decryptedProps;
      (ctx as MutableExecutionContext).auth = {
        token: accessToken,
        audience: configuredResource,
        expiresAt: tokenData.expiresAt,
        scope: [...(tokenData.scope || tokenData.grant.scope)],
        userId: tokenData.userId,
        clientId: tokenData.grant.clientId,
      };
    } else if (externalTokenResolver) {
      // No token data was found, so we validate the provided token with the provided validator.
      // Convert only the package's exported ExternalTokenError into a structured response;
      // every other thrown value retains the pre-existing failure behavior.
      let ext: ResolveExternalTokenResult | null;
      try {
        ext = await externalTokenResolver({ token: accessToken, request, env });
      } catch (error) {
        const response = this.createExternalTokenErrorResponse(error, resourceMetadataUrl, resourceServer);
        if (response) return response;
        throw error;
      }

      // Failed external validation
      if (!ext) {
        return this.createErrorResponse(
          'invalid_token',
          {
            description: 'Invalid access token',
            statusCode: 401,
            headers: {
              'WWW-Authenticate': challenge('invalid_token'),
            },
          },
          { category: 'protected-resource', reason: 'external_token_rejected' }
        );
      }

      // The resolver contract is one string; a stored 0.x array is tolerated only for
      // the provider's own token records.
      if (typeof ext.audience !== 'string' || !isExactResource(ext.audience, configuredResource)) {
        return this.createErrorResponse(
          'invalid_token',
          {
            description: 'External access token is not bound to the configured resource',
            statusCode: 401,
            headers: {
              'WWW-Authenticate': challenge('invalid_token'),
            },
          },
          { category: 'protected-resource', reason: 'external_audience_unbound' }
        );
      }

      // Validate that tokens were issued specifically for them
      if (ext.audience) {
        const requestUrl = new URL(request.url);
        const resourceServer = `${requestUrl.protocol}//${requestUrl.host}${requestUrl.pathname}${requestUrl.search}`;
        const audiences = Array.isArray(ext.audience) ? ext.audience : [ext.audience];

        // Check if any audience matches (RFC 3986: case-insensitive hostname comparison)
        const matches = audiences.some((aud) => audienceMatches(resourceServer, aud));
        if (!matches) {
          return this.createErrorResponse(
            'invalid_token',
            {
              description: 'Token audience does not match resource server',
              statusCode: 401,
              headers: {
                'WWW-Authenticate': challenge('invalid_token', 'Invalid audience'),
              },
            },
            { category: 'protected-resource', reason: 'external_audience_mismatch' }
          );
        }
      }

      // Set the external props on the context object. The resolver vouches only for the
      // audience, so the verified facts stop there.
      (ctx as MutableExecutionContext).props = ext.props;
      (ctx as MutableExecutionContext).auth = { token: accessToken, audience: configuredResource, scope: [] };
    }

    // Inject OAuth helpers into env if not already present
    if (!(env as Record<string, unknown>).OAUTH_PROVIDER) {
      (env as Record<string, unknown>).OAUTH_PROVIDER = this.createOAuthHelpers(env);
    }

    const apiHandler = apiRoute.handler;

    // Call the API handler based on its type
    if (apiHandler.type === HandlerType.EXPORTED_HANDLER) {
      // It's an object with a fetch method
      return apiHandler.handler.fetch(request as Parameters<ExportedHandlerWithFetch['fetch']>[0], env, ctx);
    } else {
      // It's a WorkerEntrypoint class - instantiate it with ctx and env in that order
      const handler = new apiHandler.handler(ctx, env);
      return handler.fetch(request);
    }
  }
  /**
   * Creates the helper methods object for OAuth operations
   * This is passed to the handler functions to allow them to interact with the OAuth system
   * @param env - Cloudflare Worker environment variables
   * @returns An instance of OAuthHelpers
   */
  public createOAuthHelpers(env: Env & ProviderEnv): OAuthHelpers {
    return new OAuthHelpersImpl<Env>(env, this);
  }

  /**
   * Saves a grant to KV with appropriate TTL based on expiration
   * @param env - The environment bindings
   * @param grantKey - The KV key for the grant
   * @param grantData - The grant data to save
   * @param now - Current timestamp in seconds
   */
  private async saveGrantWithTTL(
    env: Env & ProviderEnv,
    grantKey: string,
    grantData: Grant,
    now: number
  ): Promise<void> {
    // Use absolute expiration timestamp if grant has an expiration.
    // Cloudflare KV rejects expirations less than 60 seconds in the future, so clamp the
    // absolute expiration to that minimum plus a small margin (KV validates against its own
    // clock at write time, so an exact `now + 60` can be rejected under latency/skew). This
    // is defense-in-depth: callers that refresh near-expiry grants already treat them as
    // expired, but clamping here also protects freshly-issued grants configured with a very
    // short refreshTokenTTL.
    const minExpiration = now + KV_MIN_EXPIRATION_TTL_SECONDS + KV_EXPIRATION_CLAMP_MARGIN_SECONDS;
    const kvOptions =
      grantData.expiresAt !== undefined ? { expiration: Math.max(grantData.expiresAt, minExpiration) } : {};
    try {
      await env.OAUTH_KV.put(grantKey, JSON.stringify(grantData), grantPutOptions(grantData, kvOptions));
    } catch (error) {
      this.throwRetryableTokenStorageErrorIfKvRateLimited(error);
      throw error;
    }
  }

  private throwRetryableTokenStorageErrorIfKvRateLimited(error: unknown): never | void {
    if (!this.isKvRateLimitError(error)) return;
    throw new OAuthError('temporarily_unavailable', {
      description: 'Token issuance is temporarily unavailable; retry shortly',
      statusCode: 429,
      headers: { 'Retry-After': '30' },
      internal: { category: 'token-issuance', reason: 'kv_rate_limited', detail: error },
    });
  }

  private isKvRateLimitError(error: unknown): boolean {
    if (!(error instanceof Error)) return false;
    return /KV .*failed: 429 Too Many Requests/i.test(error.message) || /429 Too Many Requests/i.test(error.message);
  }

  /**
   * Fetches client information from KV storage or via CIMD (Client ID Metadata Document)
   * This method is not private because `OAuthHelpers` needs to call it. Note that since
   * `OAuthProviderImpl` is not exposed outside this module, this is still effectively
   * module-private.
   *
   * Supports CIMD: If clientId is an HTTPS URL with a non-root path, the metadata
   * document will be fetched from that URL instead of looking up in KV storage.
   *
   * @param env - Cloudflare Worker environment variables
   * @param clientId - The client ID to look up (can be a regular ID or an HTTPS URL for CIMD)
   * @returns The client information, or null if the client does not exist. Null means
   * definitive absence; failures to determine the answer throw instead (KV errors
   * propagate, and a CIMD metadata fetch failure throws `CimdFetchError`), so an
   * upstream outage is distinguishable from an unregistered client.
   */
  /**
   * Write a client record that is subject to `clientRegistrationTTL`. The record carries
   * the expiry it was written with, so a later token request can tell a registration the
   * provider may renew from a permanent one without listing KV. With the TTL unset the
   * record is written to last, and any stamp from an earlier configuration is dropped.
   */
  async putRegisteredClient(env: Env & ProviderEnv, client: StoredClientInfo, now: number): Promise<void> {
    const ttl = this.options.clientRegistrationTTL;
    const { registrationExpiresAt: _previous, ...record } = client;
    if (ttl === undefined) {
      await env.OAUTH_KV.put(`client:${client.clientId}`, JSON.stringify(record));
      return;
    }
    await env.OAUTH_KV.put(
      `client:${client.clientId}`,
      JSON.stringify({ ...record, registrationExpiresAt: now + ttl }),
      { expirationTtl: ttl }
    );
  }

  /**
   * Renew a dynamically registered client whose registration has passed half of
   * `clientRegistrationTTL`, so a client still exchanging tokens does not vanish from
   * under its live grants. Without this, a grant that outlives its registration fails
   * every refresh with `invalid_client` although nothing was revoked. Only records
   * stamped with `registrationExpiresAt` qualify: CIMD clients are never stored,
   * `createClient()` records never expire, and a record from before the stamp existed
   * cannot be told from a permanent one, so it keeps its original schedule and
   * re-registers once. The half-life rule bounds this to one write per client per half
   * TTL. Best effort: the token response it follows has already been produced.
   *
   * KV has no compare-and-set, so a `deleteClient()` that lands between the read below and
   * the write is undone by it, as it would be by a concurrent `updateClient()`. The window
   * is one KV round trip, once per client per half TTL; closing it needs the serialised
   * storage of #237.
   */
  private async renewClientRegistrationIfDue(
    env: Env & ProviderEnv,
    client: StoredClientInfo,
    now: number
  ): Promise<void> {
    const ttl = this.options.clientRegistrationTTL;
    if (ttl === undefined || client.registrationExpiresAt === undefined) return;
    if (client.registrationExpiresAt - now > ttl / 2) return;
    try {
      // Re-read rather than re-write the authenticated copy: the record may have been
      // updated or deleted since this request loaded it.
      const current: StoredClientInfo | null = await env.OAUTH_KV.get(`client:${client.clientId}`, { type: 'json' });
      if (current) await this.putRegisteredClient(env, current, now);
    } catch (error) {
      console.warn(`Failed to renew client registration ${client.clientId}:`, error);
    }
  }

  async getClient(env: Env & ProviderEnv, clientId: string): Promise<StoredClientInfo | null> {
    // Check if this is a CIMD (Client ID Metadata Document) URL
    if (isClientIdMetadataDocumentUrl(clientId)) {
      if (!this.options.clientIdMetadataDocumentEnabled) {
        // CIMD not enabled — treat as standard KV lookup
        const clientKey = `client:${clientId}`;
        return env.OAUTH_KV.get(clientKey, { type: 'json' });
      }
      if (!this.hasGlobalFetchStrictlyPublic()) {
        throw new Error(`CIMD is enabled but 'global_fetch_strictly_public' compatibility flag is not set.`);
      }
      try {
        return await fetchClientIdMetadataDocument(
          clientId,
          this.serverCapabilities,
          env.OAUTH_KV,
          this.options.clientIdMetadataDocumentFallback
        );
      } catch (error) {
        // CIMD fetch failed (size limit, timeout, HTTP error, invalid metadata, etc.)
        // Throw a tagged error rather than returning null: KV-backed lookups
        // already let infrastructure failures propagate, and conflating a fetch
        // failure with "client not found" hides upstream outages from deployers
        // (e.g. a WAF blocking the metadata URL reads as an unregistered client).
        console.warn(`CIMD fetch failed for ${clientId}:`, error instanceof Error ? error.message : error);
        throw new CimdFetchError(clientId, error);
      }
    }

    // Standard KV lookup
    const clientKey = `client:${clientId}`;
    return env.OAUTH_KV.get(clientKey, { type: 'json' });
  }

  /** Resolve a value to the registry's canonical spelling, requiring one value. */
  /**
   * Resolve a stored grant or token resource. A 0.x record may hold an array; it resolves
   * when exactly one configured resource appears in it, so multi-audience grants for two
   * resources this server still hosts are ambiguous and fail closed.
   */
  private findStoredConfiguredResource(value: string | string[] | undefined): string | undefined {
    if (!Array.isArray(value)) return this.findConfiguredResource(value);
    const matches = new Set<string>();
    for (const entry of value) {
      const configured = this.findConfiguredResource(entry);
      if (configured) matches.add(configured);
    }
    return matches.size === 1 ? [...matches][0] : undefined;
  }

  findConfiguredResource(value: string | string[] | undefined): string | undefined {
    // RFC 8707 §2.1 lets a request repeat the parameter; identical repetitions name one resource.
    const distinct = Array.isArray(value) ? [...new Set(value)] : [value];
    const singular = distinct.length === 1 ? distinct[0] : undefined;
    if (typeof singular !== 'string' || !validateResourceUri(singular)) return undefined;
    return this.resourceServers
      .map((server) => server.resourceMetadata.resource)
      .find((configured) => isExactResource(singular, configured));
  }

  /**
   * Resolve a client-supplied RFC 8707 resource indicator to a configured resource.
   *
   * An exact match wins. Otherwise a request may name the URL it uses at the resource
   * when that URL differs from a configured resource only by query parameters the
   * configured resource does not constrain, such as `https://mcp.example.com/mcp?mode=x`
   * for `https://mcp.example.com/mcp`. The resource server already treats that URL as
   * covered by the resource (its 401 points at the resource's metadata, and the
   * resource's tokens are accepted there), and RFC 8707 §2.2 lets the authorization
   * server map a requested value to a more general resource. The audience stays the
   * configured resource, so the token is no broader. See {@link findCoveringResource}.
   * Only client requests use this; stored audiences and configuration stay exact.
   */
  findRequestedResource(value: string | string[] | undefined): string | undefined {
    const exact = this.findConfiguredResource(value);
    if (exact) return exact;
    const distinct = Array.isArray(value) ? [...new Set(value)] : [value];
    const singular = distinct.length === 1 ? distinct[0] : undefined;
    if (typeof singular !== 'string' || !validateResourceUri(singular)) return undefined;
    return findCoveringResource(
      singular,
      this.resourceServers.map((server) => server.resourceMetadata.resource)
    );
  }

  /** Select the audience for a new interactive authorization. */
  resolveAuthorizationRequestResource(requestedResource: string | string[] | undefined): string {
    if (requestedResource === undefined) {
      const defaultResource = this.getDefaultAuthorizationResource();
      if (defaultResource) return defaultResource;
      throw new AuthorizationError('invalid_target', {
        description: 'The resource parameter is required when the authorization server has multiple resources',
      });
    }
    const configured = this.findRequestedResource(requestedResource);
    if (!configured) {
      throw new AuthorizationError('invalid_target', {
        description: 'The resource parameter must name exactly one configured protected resource',
      });
    }
    return configured;
  }

  /** Whether an existing grant belongs to the replacement bucket for a resource. */
  shouldReplaceGrantForResource(grantResource: string | string[] | undefined, resource: string): boolean {
    if (grantResource === undefined) return this.getLegacyGrantResource() === resource;
    return isExactResource(grantResource, resource);
  }

  /** Select the audience for a new non-interactive grant such as EMA. */
  private resolveNewTokenResource(requestedResource: string | string[] | undefined): string {
    try {
      return this.resolveAuthorizationRequestResource(requestedResource);
    } catch (error) {
      if (error instanceof AuthorizationError) {
        throw new OAuthError('invalid_target', {
          description: error.description,
          internal: { category: 'resource-indicator', reason: 'resource_invalid', detail: error },
        });
      }
      throw error;
    }
  }

  /** Validate explicit resource syntax and configured-resource policy. */
  private validateTokenRequestResourceIndicator(requestedResource: string | string[] | undefined): void {
    if (requestedResource === undefined) return;
    if (!this.findRequestedResource(requestedResource)) {
      throw new OAuthError('invalid_target', {
        description: 'The resource parameter must name exactly one configured protected resource',
        internal: { category: 'resource-indicator', reason: 'resource_not_configured' },
      });
    }
  }

  /** Resolve token exchange strictly within the subject token's audience ceiling. */
  private resolveTokenExchangeResource(
    requestedResource: string | string[] | undefined,
    subjectResource: string | string[] | undefined
  ): string {
    const subjectAudience = this.findStoredConfiguredResource(this.resolveStoredTokenAudience(subjectResource));
    if (!subjectAudience) {
      throw new OAuthError('invalid_target', {
        description: 'Subject token is not bound to a configured resource',
        internal: { category: 'resource-indicator', reason: 'subject_token_audience_unbound' },
      });
    }

    const resourceWasProvided = requestedResource !== undefined;
    const requestedAudience = resourceWasProvided ? this.findRequestedResource(requestedResource) : undefined;
    if (resourceWasProvided && (!requestedAudience || requestedAudience !== subjectAudience)) {
      throw new OAuthError('invalid_target', {
        description: 'The requested resource must exactly match the subject token audience',
        internal: { category: 'resource-indicator', reason: 'resource_subject_token_mismatch' },
      });
    }
    return subjectAudience;
  }

  /**
   * Resolves an access-token audience from a token request and its authorization grant.
   * The configured canonical resource is inherited when omitted and cannot be overridden.
   *
   * The grant is checked before the request. A grant bound to a resource the server no longer
   * hosts fails with `invalid_grant` even when the request names that resource, as a client
   * repeating its grant's resource on refresh does: the grant is the defect, and `invalid_grant`
   * makes conformant clients discard their tokens and re-authorize, where `invalid_target`
   * would make them fail.
   */
  private resolveTokenResource(
    requestedResource: string | string[] | undefined,
    grant: Pick<Grant, 'resource'>
  ): {
    audience: string;
    grantResourceBackfill?: string;
  } {
    const grantedResource = grant.resource;
    const resourceWasProvided = requestedResource !== undefined;
    const canonicalRequestedResource = resourceWasProvided ? this.findRequestedResource(requestedResource) : undefined;
    const binding = this.resolveGrantBinding(grantedResource);

    // The grant is sound; now the request. RFC 8707: a resource the server does not host.
    if (resourceWasProvided && !canonicalRequestedResource) {
      throw new OAuthError('invalid_target', {
        description: 'The resource parameter must name exactly one configured protected resource',
        internal: { category: 'resource-indicator', reason: 'resource_not_configured' },
      });
    }
    if (resourceWasProvided && canonicalRequestedResource !== binding.resource) {
      throw binding.legacy
        ? new OAuthError('invalid_target', {
            description: 'The requested resource does not match the server legacy-grant migration policy',
            internal: { category: 'resource-indicator', reason: 'legacy_grant_resource_mismatch' },
          })
        : new OAuthError('invalid_target', {
            description: 'The requested resource does not match the authorization grant',
            internal: { category: 'resource-indicator', reason: 'resource_grant_mismatch' },
          });
    }
    return {
      audience: binding.resource,
      ...(grantedResource === binding.resource ? {} : { grantResourceBackfill: binding.resource }),
    };
  }

  /**
   * The configured resource a stored grant belongs to: the one it is bound to, or for a grant
   * stored with no resource, the legacy-grant migration resource. Throws `invalid_grant` when
   * there is none, since only re-authorization can repair the grant.
   */
  private resolveGrantBinding(grantedResource: string | string[] | undefined): { resource: string; legacy: boolean } {
    if (grantedResource !== undefined) {
      const resource = this.findStoredConfiguredResource(grantedResource);
      if (!resource) {
        throw new OAuthError('invalid_grant', {
          description: 'The authorization grant is bound to a resource this server no longer serves. Authorize again.',
          internal: { category: 'resource-indicator', reason: 'grant_audience_unbound' },
        });
      }
      return { resource, legacy: false };
    }
    const resource = this.getLegacyGrantResource();
    if (!resource) {
      throw new OAuthError('invalid_grant', {
        description: 'This legacy authorization grant has no resource binding and must be reauthorized',
        internal: { category: 'resource-indicator', reason: 'legacy_grant_unbound' },
      });
    }
    return { resource, legacy: true };
  }

  /**
   * Creates and stores an access token
   * @param params - Options for creating the access token
   * @returns The access token string
   */
  private async createAccessToken(params: CreateAccessTokenOptions): Promise<string> {
    const { userId, grantId, clientId, scope, encryptedProps, encryptionKey, expiresIn, audience, env } = params;

    // Central guard for all access-token writes: Cloudflare KV rejects an `expirationTtl`
    // below 60 seconds, so a TTL derived from a callback override or a near-expiry source
    // must not reach the write. Callers that clamp to a source's remaining lifetime should
    // already have rejected this case with a more specific error; this is the backstop.
    if (!isValidAccessTokenTTL(expiresIn)) {
      throw new OAuthError('invalid_request', {
        description: 'Requested token lifetime must be at least 60 seconds',
        internal: { category: 'token-issuance', reason: 'requested_ttl_too_short' },
      });
    }

    // Generate access token
    const accessTokenSecret = generateRandomString(TOKEN_LENGTH);
    const accessToken = `${userId}:${grantId}:${accessTokenSecret}`;

    const now = Math.floor(Date.now() / 1000);
    const accessTokenId = await generateTokenId(accessToken);
    const accessTokenExpiresAt = now + expiresIn;

    // Wrap the key for the access token
    const accessTokenWrappedKey = await wrapKeyWithToken(accessToken, encryptionKey);

    // Store access token with denormalized grant information
    const accessTokenData: Token = {
      id: accessTokenId,
      grantId: grantId,
      userId: userId,
      createdAt: now,
      expiresAt: accessTokenExpiresAt,
      audience: audience,
      scope: scope,
      wrappedEncryptionKey: accessTokenWrappedKey,
      grant: {
        clientId: clientId,
        scope: scope,
        encryptedProps: encryptedProps,
      },
    };

    // Save access token with TTL
    try {
      await env.OAUTH_KV.put(`token:${userId}:${grantId}:${accessTokenId}`, JSON.stringify(accessTokenData), {
        expirationTtl: expiresIn,
      });
    } catch (error) {
      this.throwRetryableTokenStorageErrorIfKvRateLimited(error);
      throw error;
    }

    return accessToken;
  }

  /**
   * Restricts requested scopes to the scopes available for the current flow.
   * If no scope is requested, all available scopes are returned.
   * @param requestedScope - The scope parameter from the request (string or array)
   * @param allowedScopes - The maximum scopes available for the current flow
   * @returns The requested scopes that are included in the allowed scopes
   */
  /** Keep only scopes in `scopesSupported`, when the deployer configured one. */
  private limitToSupportedScopes(scopes: string[]): string[] {
    const supported = this.options.scopesSupported;
    return supported ? scopes.filter((scope) => supported.includes(scope)) : scopes;
  }

  private downscope(requestedScope: string | string[] | undefined, allowedScopes: string[]): string[] {
    if (!requestedScope) return allowedScopes;

    const requestedScopes: string[] =
      typeof requestedScope === 'string' ? requestedScope.split(' ').filter(Boolean) : requestedScope;

    return requestedScopes.filter((scope: string) => allowedScopes.includes(scope));
  }

  /**
   * Checks if the global_fetch_strictly_public compatibility flag is enabled.
   * This flag is required for CIMD to prevent SSRF attacks.
   * See: https://developers.cloudflare.com/workers/configuration/compatibility-flags/#global-fetch-strictly-public
   */
  private hasGlobalFetchStrictlyPublic(): boolean {
    const compatFlags =
      typeof Cloudflare !== 'undefined' && Cloudflare.compatibilityFlags ? Cloudflare.compatibilityFlags : null;
    return !!compatFlags?.global_fetch_strictly_public;
  }

  /**
   * Builds a WWW-Authenticate header value with resource_metadata per RFC 9728 §5.1
   */
  private buildWwwAuthenticateHeader(
    resourceMetadataUrl: string | undefined,
    error?: string,
    errorDescription?: string,
    requiredScopes: string[] = [],
    resourceServer: NormalizedResourceServer<Env> = this.resourceServers[0]
  ): string {
    let header = 'Bearer realm="OAuth"';
    if (resourceMetadataUrl) {
      header += `, resource_metadata="${resourceMetadataUrl}"`;
    }
    if (error) {
      header += `, error="${error}"`;
    }
    const challengeScopes =
      requiredScopes.length > 0
        ? this.normalizeProtectedResourceScopes(requiredScopes)
        : this.getProtectedResourceScopes(resourceServer);
    if (challengeScopes.length > 0) {
      header += `, scope="${challengeScopes.join(' ')}"`;
    }
    if (errorDescription) {
      header += `, error_description="${errorDescription}"`;
    }
    return header;
  }

  /** Build the RFC 9728 well-known URL for the configured canonical resource. */
  private getConfiguredResourceMetadataUrl(resource: string): string {
    const authorityStart = resource.indexOf('://') + 3;
    const suffixOffset = resource.slice(authorityStart).search(/[/?]/);
    const suffixStart = suffixOffset === -1 ? resource.length : authorityStart + suffixOffset;
    let suffix = resource.slice(suffixStart);
    if (suffix === '/') suffix = '';
    if (suffix.startsWith('/?')) suffix = suffix.slice(1);
    return resource.slice(0, suffixStart) + PROTECTED_RESOURCE_WELL_KNOWN_PREFIX + suffix;
  }

  /**
   * RFC 9728 §3.3 requires metadata fetched from a challenge to identify the
   * original protected-resource URL. Descendant and alias routes can still use
   * a base audience, but must not advertise a document for a different URL.
   */
  private getResourceMetadataUrlForRequest(
    requestUrl: URL,
    resourceServer: NormalizedResourceServer<Env>
  ): string | undefined {
    const configuredResource = resourceServer.resourceMetadata.resource;
    if (isExactResource(requestUrl.href, configuredResource)) {
      return this.getConfiguredResourceMetadataUrl(configuredResource);
    }

    // RFC 9728 §5.1 permits the canonical document on any request the resource covers.
    // A canonical path is the base audience for its path-boundary descendants, so a 401
    // at /mcp/messages still points clients at the metadata for /mcp. A resource with a
    // query covers only requests that carry that query.
    const resourceUrl = new URL(configuredResource);
    if (
      requestUrl.origin === resourceUrl.origin &&
      requestCarriesResourceQuery(requestUrl, resourceUrl) &&
      isPathDescendant(requestUrl.pathname, resourceUrl.pathname)
    ) {
      return this.getConfiguredResourceMetadataUrl(configuredResource);
    }

    return undefined;
  }

  /**
   * Helper function to create OAuth error responses.
   *
   * `internal` (optional) carries a tagged, server-side-only reason. It is
   * forwarded to the deployer's `onError` hook but never placed on the wire,
   * so the public response stays RFC-compliant and free of information leak
   * while the deployer can still observe which check failed.
   */
  private createErrorResponse(
    code: string,
    options: OAuthErrorOptions,
    internal: OAuthErrorInternal,
    request?: Request
  ): Response {
    const { description } = options;
    const responseStatus = options.statusCode ?? 400;
    // RFC 6749 §5.2 / OAuth 2.1 §3.2.4 show `Cache-Control: no-store` on error
    // responses; mirror that so OAuth state isn't cached by intermediaries.
    // Caller-supplied headers (e.g. Retry-After, WWW-Authenticate) take precedence.
    const responseHeaders = { ...NO_CACHE_HEADERS, ...(options.headers ?? {}) };

    // Notify the user of the error and allow them to override the response
    const customErrorResponse = this.options.onError?.({
      code,
      description,
      status: responseStatus,
      headers: responseHeaders,
      internal,
      ...(request ? { request } : {}),
    });
    const body = JSON.stringify({
      error: code,
      error_description: description,
    });

    const response =
      customErrorResponse ??
      new Response(body, {
        status: responseStatus,
        headers: {
          'Content-Type': 'application/json',
          ...responseHeaders,
        },
      });
    this.errorResponses.add(response);
    return response;
  }
}

// Constants
/**
 * Error class for OAuth operations
 * Carries OAuth error code and description for proper error responses
 */

/** Options accepted by the {@link ExternalTokenError} constructor. */
export interface ExternalTokenErrorOptions {
  /**
   * Public description returned in the OAuth `error_description` field.
   * Do not include credentials, upstream response bodies, or private diagnostics.
   */
  description: string;

  /** HTTP status returned to the protected-resource client. */
  statusCode: number;

  /** Additional public response headers, such as `Retry-After`. */
  headers?: Record<string, string>;

  /**
   * Minimum scopes needed for the protected-resource operation.
   *
   * For `403 insufficient_scope`, these values are validated, deduplicated,
   * and added to the synthesized `WWW-Authenticate` challenge. Each value must
   * use the OAuth scope-token grammar from RFC 6749 §3.3.
   */
  requiredScopes?: string[];
}

/**
 * Intentional public error from an external bearer-token validator.
 *
 * Throw only from `resolveExternalToken` when an expected validation outcome
 * should become a structured protected-resource response. Ordinary errors and
 * {@link OAuthError} retain their pre-existing behavior and propagate as
 * unexpected failures.
 */
export class ExternalTokenError extends Error {
  /** OAuth error code returned in the response body and, when applicable, challenge. */
  public readonly code: OAuthTokenErrorCode;
  /** Public description returned as `error_description`. */
  public readonly description: string;
  /** HTTP status returned to the protected-resource client. */
  public readonly statusCode: number;
  /** Additional public response headers. */
  public readonly headers?: Record<string, string>;
  /** Minimum scopes for an `insufficient_scope` challenge. */
  public readonly requiredScopes?: string[];

  /**
   * Creates an intentional external-token validation error.
   * @param code - Standard OAuth error code to return
   * @param options - Public response details
   */
  constructor(code: OAuthTokenErrorCode, options: ExternalTokenErrorOptions) {
    super(options.description);
    this.name = 'ExternalTokenError';
    this.code = code;
    this.description = options.description;
    this.statusCode = options.statusCode;
    this.headers = options.headers;
    this.requiredScopes = options.requiredScopes;
  }
}

/**
 * Thrown when fetching a Client ID Metadata Document (CIMD) fails — the
 * server-to-server fetch errored, timed out, or returned an invalid document.
 * Distinct from a client that simply does not exist, which is reported as a
 * null client lookup result.
 *
 * At the token endpoint the provider handles this itself: the wire response
 * stays a generic `invalid_client` / "Client not found", and the failure is
 * reported through the `onError` hook's `internal` field (category
 * `client-id-metadata-document`) together with the originating `request`.
 *
 * `OAuthHelpers` methods that look up clients (`lookupClient`, and methods
 * built on it such as `exchangeToken`) let this error propagate to the
 * caller. Callers that previously relied on a `null` result for these
 * failures should catch it to preserve their error contract.
 */
export class CimdFetchError extends Error {
  /** Stable reason slug suitable for telemetry and control flow. */
  public readonly reason = 'metadata_resolution_failed' as const;
  /** The CIMD URL whose fetch or validation failed. */
  public readonly metadataUrl: string;
  /** The underlying failure message (e.g. "Failed to fetch client metadata: HTTP 403"). */
  public readonly detail: string;

  /**
   * Creates an error for a failed CIMD fetch or validation.
   * @param metadataUrl - The CIMD URL that could not be resolved
   * @param cause - The underlying fetch or validation failure
   */
  constructor(metadataUrl: string, cause: unknown) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(`CIMD fetch failed for ${metadataUrl}: ${detail}`);
    this.name = 'CimdFetchError';
    this.metadataUrl = metadataUrl;
    this.detail = detail;
  }
}

/**
 * Default expiration time for access tokens (1 hour in seconds)
 */
const DEFAULT_ACCESS_TOKEN_TTL = 60 * 60;

/**
 * Default expiration time for refresh tokens (30 days in seconds)
 */
const DEFAULT_REFRESH_TOKEN_TTL = 30 * 24 * 60 * 60;

/**
 * Default expiration time for dynamically registered clients (90 days in seconds)
 */
const DEFAULT_CLIENT_REGISTRATION_TTL = 90 * 24 * 60 * 60;

/**
 * Minimum number of seconds an absolute KV expiration must be in the future.
 * Cloudflare KV rejects `put` calls whose `expiration` is less than 60 seconds
 * away with "400 Invalid expiration ... Expiration times must be at least 60
 * seconds in the future." We use this to treat near-expiry grants as expired and
 * to clamp absolute expirations when writing grants back to KV.
 */
const KV_MIN_EXPIRATION_TTL_SECONDS = 60;

/** Whether a registration refused without `none` on offer would otherwise have been a public client. */
function wouldRegisterPublicClient(
  clientMetadata: Record<string, unknown> | undefined,
  server: OAuthServerCapabilities
): boolean {
  if (!clientMetadata) return false;
  try {
    return resolveDynamicClientRegistrationMetadata(clientMetadata, server).tokenEndpointAuthMethod === 'none';
  } catch {
    return false;
  }
}

/** The combined provider's resource metadata with its required scopes resolved into `scopes_supported`. */
function withRequiredScopes(
  metadata: OAuthProtectedResourceMetadata,
  requiredScopes: string[] | undefined
): OAuthProtectedResourceMetadata {
  if (!metadata || typeof metadata !== 'object') return metadata;
  const { scopes_supported: deprecated, ...rest } = metadata;
  const scopes = resolveRequiredScopes(requiredScopes, deprecated);
  return scopes === undefined ? rest : { ...rest, scopes_supported: scopes };
}

/** A refresh-token lifetime: 0 for "issue no refresh token", else a lifetime KV can store. */
function isValidRefreshTokenTTL(ttl: unknown): ttl is number {
  return ttl === 0 || isValidAccessTokenTTL(ttl as number);
}

/**
 * Reads a `purgeExpiredData` cursor: the phase to resume and KV's opaque cursor within it
 * (empty for the start of that phase). No cursor starts a new sweep with the grants.
 */
function parsePurgeCursor(cursor: string | undefined): { phase: 'grants' | 'tokens'; kvCursor?: string } {
  if (cursor === undefined) return { phase: 'grants' };
  const separator = cursor.indexOf(':');
  const phase = cursor.slice(0, separator);
  if (separator < 0 || (phase !== 'grants' && phase !== 'tokens')) {
    throw new TypeError('Invalid purgeExpiredData cursor');
  }
  const kvCursor = cursor.slice(separator + 1);
  return kvCursor ? { phase, kvCursor } : { phase };
}

/**
 * RFC 6749 §6: a token request may narrow the grant's scopes. One that names scopes but none the
 * grant holds would otherwise get a token with no scope at all; it is `invalid_scope` instead.
 */
function grantsNoneOfTheRequestedScopes(requested: string | string[] | undefined, granted: string[]): boolean {
  const named = typeof requested === 'string' ? requested.split(' ').filter(Boolean) : (requested ?? []);
  return named.length > 0 && granted.length === 0;
}

/** Reads a request body as text, or returns undefined once it passes `maxBytes`. */
async function readTextWithLimit(request: Request, maxBytes: number): Promise<string | undefined> {
  const reader = request.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      // Not awaited: on a teed body (the handler keeps a clone for the registration callback),
      // cancelling one branch settles only once the caller cancels the other too.
      reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function isValidAccessTokenTTL(value: number): boolean {
  return Number.isInteger(value) && value >= KV_MIN_EXPIRATION_TTL_SECONDS;
}

/**
 * Safety margin (seconds) added on top of `KV_MIN_EXPIRATION_TTL_SECONDS` when clamping an
 * absolute KV expiration. Absolute expirations are validated against KV's clock at the
 * moment the write is processed, so writing exactly `now + 60` can be rejected once
 * worker→KV latency or minor clock skew is accounted for. The margin keeps clamped writes
 * comfortably above KV's hard minimum without meaningfully extending a grant's lifetime.
 */
const KV_EXPIRATION_CLAMP_MARGIN_SECONDS = 5;

/**
 * Default batch size for purgeExpiredData. Conservative to stay within
 * Cloudflare's 1000 subrequest limit per invocation.
 */
const DEFAULT_PURGE_BATCH_SIZE = 50;

/**
 * Maximum supported Cloudflare KV list page size.
 */
const MAX_KV_LIST_LIMIT = 1000;

/**
 * How many grants written without key metadata `completeAuthorization()` reads at
 * once while looking for grants to replace. Grants written with key metadata are
 * matched from `list()` alone and never read.
 */
const DEFAULT_REVOKE_EXISTING_GRANTS_BATCH_SIZE = 50;

/**
 * The fields a new authorization matches an existing grant on, mirrored into the
 * grant key's KV metadata so `list()` returns them and `completeAuthorization()` does
 * not have to read every grant record the user has. Nothing here is secret: the
 * grant record already stores both in the clear.
 */
interface GrantKeyMetadata {
  clientId: string;
  resource?: string | string[];
}

/** KV serialises key metadata as JSON and rejects a write carrying more than this. */
const MAX_KV_METADATA_BYTES = 1024;

/**
 * Key metadata for a grant record, or `undefined` when it would not fit. A grant
 * written without metadata is read individually when scanned, exactly like a grant
 * written before metadata existed; that only happens when a `client_id` and its
 * resources together exceed a kilobyte.
 */
function grantKeyMetadata(grant: Grant): GrantKeyMetadata | undefined {
  const metadata: GrantKeyMetadata = { clientId: grant.clientId };
  if (grant.resource !== undefined) metadata.resource = grant.resource;
  const bytes = new TextEncoder().encode(JSON.stringify(metadata)).byteLength;
  return bytes <= MAX_KV_METADATA_BYTES ? metadata : undefined;
}

/** Every grant write goes through here so the key metadata cannot drift from the record. */
function grantPutOptions(grant: Grant, expiry: KVNamespacePutOptions = {}): KVNamespacePutOptions {
  const metadata = grantKeyMetadata(grant);
  return metadata ? { ...expiry, metadata } : expiry;
}

/** Splits `grant:{userId}:{grantId}`. Grant IDs never contain `:`, so the last one separates them. */
function parseGrantKey(name: string): { userId: string; grantId: string } | undefined {
  const rest = name.slice('grant:'.length);
  const separator = rest.lastIndexOf(':');
  if (!name.startsWith('grant:') || separator <= 0 || separator === rest.length - 1) return undefined;
  return { userId: rest.slice(0, separator), grantId: rest.slice(separator + 1) };
}

/** Whether a listed key carries metadata this version can match a grant on. */
function isGrantKeyMetadata(value: unknown): value is GrantKeyMetadata {
  if (typeof value !== 'object' || value === null) return false;
  const { clientId, resource } = value as Record<string, unknown>;
  return (
    typeof clientId === 'string' && (resource === undefined || typeof resource === 'string' || Array.isArray(resource))
  );
}

/**
 * Length of generated token strings
 */
const TOKEN_LENGTH = 32;
const ISSUED_GRANT_ID_PATTERN = /^[A-Za-z0-9_-]{16}$/;
const ISSUED_TOKEN_SECRET_PATTERN = new RegExp(`^[A-Za-z0-9_-]{${TOKEN_LENGTH}}$`);

// Helper Functions
/**
 * Checks if a resource server matches an audience claim.
 * Uses origin comparison (case-insensitive hostname via URL normalization)
 * and path-prefix matching on path boundaries for RFC 8707 resource indicators.
 * @param resourceServerUrl - The resource server URL (from request)
 * @param audienceValue - The audience value from token
 * @returns true if they match, false otherwise
 */
function audienceMatches(resourceServerUrl: string, audienceValue: string): boolean {
  try {
    const resource = new URL(resourceServerUrl);
    const audience = new URL(audienceValue);

    // Origins must always match (case-insensitive via URL normalization)
    if (resource.origin !== audience.origin) {
      return false;
    }

    // A query-bearing resource identifier names a more specific resource. A request
    // may add parameters of its own but must preserve the audience's.
    if (!requestCarriesResourceQuery(resource, audience)) {
      return false;
    }

    // Origin-only audience matches any path (backward compatibility)
    if (audience.pathname === '/' || audience.pathname === '') {
      return true;
    }

    // Path-aware audience: prefix match on path boundary (RFC 8707)
    // e.g. audience "/api" matches request "/api", "/api/", "/api/users"
    // but does NOT match "/api-v2" or "/apiary"
    const descendantPrefix = audience.pathname.endsWith('/') ? audience.pathname : audience.pathname + '/';
    return resource.pathname === audience.pathname || resource.pathname.startsWith(descendantPrefix);
  } catch {
    return false;
  }
}

/** Whether a request or audience names one canonical configured resource. */
function isExactResource(value: string | string[] | undefined, configuredResource: string): boolean {
  // A stored 0.x record may carry an array audience; it is bound to a configured resource
  // when that resource appears in it. New tokens always carry exactly one audience.
  if (Array.isArray(value)) {
    return value.some((entry) => typeof entry === 'string' && resourceMatches(entry, configuredResource));
  }
  return typeof value === 'string' && resourceMatches(value, configuredResource);
}

/** RFC 9110 §9.3.2: a HEAD response carries the GET headers and no body. */
function withoutBodyForHead(request: Request, response: Response): Response {
  if (request.method !== 'HEAD') return response;
  return new Response(null, { status: response.status, headers: response.headers });
}

/** Whether `candidate` is `base` or a path-boundary descendant of it (trailing slashes ignored). */
function isPathDescendant(candidate: string, base: string): boolean {
  if (base === '' || base === '/') return true;
  // A trailing slash is significant in a resource identifier, as it is for the audience
  // check: "/mcp/" covers "/mcp/" and "/mcp/x" but not "/mcp".
  if (base.endsWith('/')) return candidate.startsWith(base);
  return candidate === base || candidate.startsWith(`${base}/`);
}

/**
 * Hashes a secret value using SHA-256
 * @param secret - The secret value to hash
 * @returns A hex string representation of the hash
 */
async function hashSecret(secret: string): Promise<string> {
  // Use the same approach as generateTokenId for consistency
  return generateTokenId(secret);
}

type BasicAuthorizationResult =
  | { kind: 'not-basic' }
  | { kind: 'malformed' }
  | { kind: 'credentials'; clientId: string; clientSecret: string };

/**
 * Parses RFC 6749 HTTP Basic client credentials.
 */
function parseBasicAuthorizationHeader(header: string | null): BasicAuthorizationResult {
  if (!header) return { kind: 'not-basic' };

  const schemeEnd = header.search(/[ \t]/);
  const scheme = schemeEnd === -1 ? header : header.slice(0, schemeEnd);
  if (scheme.toLowerCase() !== 'basic') return { kind: 'not-basic' };

  if (schemeEnd === -1) return { kind: 'malformed' };
  const encodedCredentials = header.slice(schemeEnd).trim();
  if (!encodedCredentials || /[ \t]/.test(encodedCredentials)) return { kind: 'malformed' };

  try {
    const credentials = atob(encodedCredentials);
    const separatorIndex = credentials.indexOf(':');
    if (separatorIndex === -1) return { kind: 'malformed' };

    return {
      kind: 'credentials',
      clientId: decodeFormUrlEncodedComponent(credentials.slice(0, separatorIndex)),
      clientSecret: decodeFormUrlEncodedComponent(credentials.slice(separatorIndex + 1)),
    };
  } catch {
    return { kind: 'malformed' };
  }
}

/**
 * Decodes an application/x-www-form-urlencoded component.
 * @param value - The encoded component value
 * @returns The decoded component value
 */
function decodeFormUrlEncodedComponent(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, ' '));
}

/**
 * Whether a bearer credential has the exact shape of a token this provider issues:
 * `{userId}:{grantId}:{secret}`, with a 16-character grant ID and a TOKEN_LENGTH secret from
 * generateRandomString's alphabet. Parsed from the right, because a deployer's user ID may itself
 * contain `:`. An external credential with exactly this shape would be treated as ours; opaque API
 * keys, PATs and JWTs don't have it.
 */
function isIssuedTokenFormat(token: string): boolean {
  const parts = token.split(':');
  if (parts.length < 3) return false;
  const secret = parts[parts.length - 1];
  const grantId = parts[parts.length - 2];
  const userId = parts.slice(0, -2).join(':');
  return userId.length > 0 && ISSUED_GRANT_ID_PATTERN.test(grantId) && ISSUED_TOKEN_SECRET_PATTERN.test(secret);
}

/**
 * Generates a cryptographically secure random string
 * @param length - The length of the string to generate
 * @returns A random string of the specified length
 */
function generateRandomString(length: number): string {
  const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let result = '';
  const values = new Uint8Array(length);
  crypto.getRandomValues(values);
  for (let i = 0; i < length; i++) {
    result += characters.charAt(values[i] % characters.length);
  }
  return result;
}

/**
 * Generates a token ID by hashing the token value using SHA-256
 * @param token - The token to hash
 * @returns A hex string representation of the hash
 */
async function generateTokenId(token: string): Promise<string> {
  // Convert the token string to a Uint8Array
  const encoder = new TextEncoder();
  const data = encoder.encode(token);

  // Use the WebCrypto API to create a SHA-256 hash
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);

  // Convert the hash to a hex string
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');

  return hashHex;
}

/**
 * Checks if a URI is a loopback redirect URI (127.0.0.0/8, ::1, or localhost).
 * Per RFC 8252 Section 7.3, loopback IPs get special port handling. This library
 * applies the same port flexibility to localhost for native apps (e.g., Claude Code).
 */
function isLoopbackUri(uri: string): boolean {
  try {
    return isLoopbackHostname(new URL(uri).hostname);
  } catch {
    return false;
  }
}

/**
 * Validates a redirect URI against registered URIs with RFC 8252 loopback support.
 * For loopback URIs (127.x.x.x, ::1, localhost), any port is allowed as long as scheme, host, path, and query match.
 * For non-loopback URIs, exact match is required.
 */
function isValidRedirectUri(requestUri: string, registeredUris: string[]): boolean {
  return registeredUris.some((registered) => {
    // For loopback URIs, allow any port (RFC 8252 Section 7.3)
    if (isLoopbackUri(requestUri) && isLoopbackUri(registered)) {
      try {
        const reqUrl = new URL(requestUri);
        const regUrl = new URL(registered);
        // Must match scheme, hostname, pathname, and query (ignore port only)
        return (
          reqUrl.protocol === regUrl.protocol &&
          reqUrl.hostname === regUrl.hostname &&
          reqUrl.pathname === regUrl.pathname &&
          reqUrl.search === regUrl.search
        );
      } catch {
        return false;
      }
    }
    // Non-loopback: exact match required
    return requestUri === registered;
  });
}

/**
 * Encodes a string as base64url (URL-safe base64)
 * @param str - The string to encode
 * @returns The base64url encoded string
 */
function base64UrlEncode(str: string): string {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Encodes an ArrayBuffer as base64 string
 * @param buffer - The ArrayBuffer to encode
 * @returns The base64 encoded string
 */
function arrayBufferToBase64(buffer: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

/**
 * Decodes a base64 string to an ArrayBuffer
 * @param base64 - The base64 string to decode
 * @returns The decoded ArrayBuffer
 */
function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Encrypts props data with a newly generated key
 * @param data - The data to encrypt
 * @returns An object containing the encrypted data and the generated key
 */
async function encryptProps(data: any): Promise<{ encryptedData: string; key: CryptoKey }> {
  // Generate a new encryption key for this specific props data
  // @ts-ignore
  const key: CryptoKey = await crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true, // extractable
    ['encrypt', 'decrypt']
  );

  // Use a constant IV (all zeros) since each key is used only once
  const iv = new Uint8Array(12);

  // Convert data to string
  const jsonData = JSON.stringify(data);
  const encoder = new TextEncoder();
  const encodedData = encoder.encode(jsonData);

  // Encrypt the data
  const encryptedBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
    },
    key,
    encodedData
  );

  // Convert to base64 for storage
  return {
    encryptedData: arrayBufferToBase64(encryptedBuffer),
    key,
  };
}

/**
 * Decrypts encrypted props data using the provided key
 * @param key - The CryptoKey to use for decryption
 * @param encryptedData - The encrypted data as a base64 string
 * @returns The decrypted data object
 */
async function decryptProps(key: CryptoKey, encryptedData: string): Promise<any> {
  // Convert base64 string back to ArrayBuffer
  const encryptedBuffer = base64ToArrayBuffer(encryptedData);

  // Use the same constant IV (all zeros) that was used for encryption
  const iv = new Uint8Array(12);

  // Decrypt the data
  const decryptedBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
    },
    key,
    encryptedBuffer
  );

  // Convert the decrypted buffer to a string, then parse as JSON
  const decoder = new TextDecoder();
  const jsonData = decoder.decode(decryptedBuffer);
  return JSON.parse(jsonData);
}

// Static HMAC key for wrapping key derivation
// This ensures that even if someone has the token ID, they can't derive the wrapping key
// We use a fixed array of 32 bytes for optimal performance
const WRAPPING_KEY_HMAC_KEY = new Uint8Array([
  0x22, 0x7e, 0x26, 0x86, 0x8d, 0xf1, 0xe1, 0x6d, 0x80, 0x70, 0xea, 0x17, 0x97, 0x5b, 0x47, 0xa6, 0x82, 0x18, 0xfa,
  0x87, 0x28, 0xae, 0xde, 0x85, 0xb5, 0x1d, 0x4a, 0xd9, 0x96, 0xca, 0xca, 0x43,
]);

/**
 * Derives a wrapping key from a token string
 * This intentionally uses a different method than token ID generation
 * to ensure the token ID cannot be used to derive the wrapping key
 * @param tokenStr - The token string to use as key material
 * @returns A Promise resolving to the derived CryptoKey
 */
async function deriveKeyFromToken(tokenStr: string): Promise<CryptoKey> {
  const encoder = new TextEncoder();

  // Import the pre-defined HMAC key (already 32 bytes)
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    WRAPPING_KEY_HMAC_KEY,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  // Use HMAC-SHA256 to derive the wrapping key material
  const hmacResult = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(tokenStr));

  // Import the HMAC result as the wrapping key
  return await crypto.subtle.importKey(
    'raw',
    hmacResult,
    { name: 'AES-KW' },
    false, // not extractable
    ['wrapKey', 'unwrapKey']
  );
}

/**
 * Wraps an encryption key using a token-derived key
 * @param tokenStr - The token string to use for key wrapping
 * @param keyToWrap - The encryption key to wrap
 * @returns A Promise resolving to the wrapped key as a base64 string
 */
async function wrapKeyWithToken(tokenStr: string, keyToWrap: CryptoKey): Promise<string> {
  // Derive a key from the token
  const wrappingKey = await deriveKeyFromToken(tokenStr);

  // Wrap the encryption key
  const wrappedKeyBuffer = await crypto.subtle.wrapKey('raw', keyToWrap, wrappingKey, { name: 'AES-KW' });

  // Convert to base64 for storage
  return arrayBufferToBase64(wrappedKeyBuffer);
}

/**
 * Unwraps an encryption key using a token-derived key
 * @param tokenStr - The token string used for key wrapping
 * @param wrappedKeyBase64 - The wrapped key as a base64 string
 * @returns A Promise resolving to the unwrapped CryptoKey
 */
async function unwrapKeyWithToken(tokenStr: string, wrappedKeyBase64: string): Promise<CryptoKey> {
  // Derive a key from the token
  const wrappingKey = await deriveKeyFromToken(tokenStr);

  // Convert base64 wrapped key to ArrayBuffer
  const wrappedKeyBuffer = base64ToArrayBuffer(wrappedKeyBase64);

  // Unwrap the key
  return await crypto.subtle.unwrapKey(
    'raw',
    wrappedKeyBuffer,
    wrappingKey,
    { name: 'AES-KW' },
    { name: 'AES-GCM' },
    true, // extractable
    ['encrypt', 'decrypt']
  );
}

/**
 * Class that implements the OAuth helper methods
 * Provides methods for OAuth operations needed by handlers
 */
class OAuthHelpersImpl<Env = Cloudflare.Env> implements OAuthHelpers {
  private env: Env & ProviderEnv;
  private provider: OAuthProviderImpl<Env>;

  /**
   * Creates a new OAuthHelpers instance
   * @param env - Cloudflare Worker environment variables
   * @param provider - Reference to the parent provider instance
   */
  constructor(env: Env & ProviderEnv, provider: OAuthProviderImpl<Env>) {
    this.env = env;
    this.provider = provider;
  }

  /**
   * Parses an OAuth authorization request from the HTTP request
   * @param request - The HTTP request containing OAuth parameters
   * @returns The parsed authorization request parameters
   * @throws AuthorizationError for expected authorization-request validation failures
   * @throws CimdFetchError when the client ID is a CIMD URL whose document cannot be resolved
   */
  async parseAuthRequest(request: Request): Promise<AuthRequest> {
    const url = new URL(request.url);
    // The combined OAuthProvider never checked which URL the application parsed from; the
    // role-based server host-gates its authorize endpoint against the explicit issuer.
    if (this.provider.hasExplicitIssuer && !this.provider.isAuthorizationEndpointRequest(url)) {
      throw new AuthorizationError('invalid_request', {
        description: 'Authorization request was sent to an unconfigured endpoint',
      });
    }
    const responseType = url.searchParams.get('response_type') || '';
    const clientId = url.searchParams.get('client_id') || '';
    const redirectUri = url.searchParams.get('redirect_uri') || '';
    const scope = (url.searchParams.get('scope') || '').split(' ').filter(Boolean);
    const state = url.searchParams.get('state') || '';
    const codeChallenge = url.searchParams.get('code_challenge') || undefined;
    const codeChallengeMethod = url.searchParams.get('code_challenge_method') || undefined;
    const issuer = this.provider.getAuthorizationServerIssuer(url);
    // RFC 8707 Section 2.1: Multiple resource parameters MAY be used
    const resourceParams = url.searchParams.getAll('resource');
    const resourceParam =
      resourceParams.length > 0 ? (resourceParams.length === 1 ? resourceParams[0] : resourceParams) : undefined;

    if (!clientId) {
      throw new AuthorizationError('invalid_request', { description: 'client_id is required' });
    }

    const clientInfo = await this.lookupClient(clientId);
    if (!clientInfo) {
      throw new AuthorizationError('invalid_request', { description: 'Invalid client_id' });
    }

    try {
      // Applied at authorization too, so clients registered before the policy are held to it.
      validateRedirectUri(redirectUri, this.provider.serverCapabilities);
    } catch {
      throw new AuthorizationError('invalid_request', { description: 'Invalid redirect URI' });
    }
    if (!redirectUri || !isValidRedirectUri(redirectUri, clientInfo.redirectUris)) {
      throw new AuthorizationError('invalid_request', { description: 'Invalid redirect URI' });
    }

    const withRedirect = (error: AuthorizationError): never => {
      throw withAuthorizationRedirect(error, redirectUri, state || undefined, issuer);
    };

    // Resource, response type, and PKCE errors are redirectable only after the
    // exact client redirect URI above has been validated.
    let resource: string;
    try {
      resource = this.provider.resolveAuthorizationRequestResource(resourceParam);
    } catch (error) {
      if (error instanceof AuthorizationError) withRedirect(error);
      throw error;
    }

    try {
      validateAuthorizationResponseType(this.provider.serverCapabilities, responseType, clientInfo.responseTypes);
      validateAuthorizationPkce(
        this.provider.serverCapabilities,
        { responseType, codeChallenge, codeChallengeMethod },
        clientInfo
      );
    } catch (error) {
      if (error instanceof AuthorizationError) withRedirect(error);
      throw error;
    }

    return {
      responseType,
      clientId,
      redirectUri,
      scope,
      state,
      codeChallenge,
      codeChallengeMethod,
      resource,
      issuer,
    };
  }

  /**
   * Looks up a client by its client ID
   * @param clientId - The client ID to look up
   * @returns A Promise resolving to the client info, or null if the client does not
   * exist. Null means definitive absence; failures to determine the answer throw
   * instead (KV errors propagate, and a CIMD metadata fetch failure throws
   * `CimdFetchError`), so an upstream outage cannot masquerade as an unregistered
   * client.
   * @throws CimdFetchError when the client ID is a CIMD URL and fetching or
   * validating the metadata document fails.
   */
  async lookupClient(clientId: string): Promise<ClientInfo | null> {
    const client = await this.provider.getClient(this.env, clientId);
    return client ? toPublicClientInfo(client) : null;
  }

  /**
   * Completes an authorization request by creating a grant and an authorization code.
   * @param options - Options specifying the grant details
   * @returns A Promise resolving to an object containing the redirect URL
   * @throws Error when the request's response type is not permitted
   * @throws CimdFetchError when the client ID is a CIMD URL whose document cannot be resolved
   */
  async completeAuthorization(options: CompleteAuthorizationOptions): Promise<{ redirectTo: string }> {
    const { clientId, redirectUri } = options.request;

    if (!clientId || !redirectUri) {
      throw new Error('Client ID and Redirect URI are required in the authorization request.');
    }
    // `:` separates the parts of issued tokens and grant keys (`userId:grantId:secret`,
    // `grant:{userId}:{grantId}`). A user ID containing it yields tokens that can never be
    // validated, and grant keys that another user's `grant:{userId}:` prefix would match.
    if (typeof options.userId !== 'string' || options.userId.length === 0 || options.userId.includes(':')) {
      throw new TypeError('userId must be a non-empty string without ":"');
    }

    // Re-validate the redirectUri to prevent open redirect vulnerabilities
    const clientInfo = await this.lookupClient(clientId);
    if (!clientInfo || !isValidRedirectUri(redirectUri, clientInfo.redirectUris)) {
      throw new Error(
        'Invalid redirect URI. The redirect URI provided does not match any registered URI for this client.'
      );
    }
    // The policy parseAuthRequest() applied, for a caller-built request: a Client ID Metadata
    // Document may list redirect URIs the policy refuses, and a code must never be sent to one.
    try {
      validateRedirectUri(redirectUri, this.provider.serverCapabilities);
    } catch {
      throw new AuthorizationError('invalid_request', { description: 'Invalid redirect URI' });
    }
    validateAuthorizationResponseType(
      this.provider.serverCapabilities,
      options.request.responseType,
      clientInfo.responseTypes
    );

    // Callers can pass a reconstructed AuthRequest rather than one returned by
    // parseAuthRequest(), so re-apply registry selection before any mutation.
    const effectiveResource = this.provider.resolveAuthorizationRequestResource(options.request.resource);

    // Re-apply PKCE policy after client, redirect, response-type, and resource
    // validation, preserving their established error precedence while still
    // rejecting before any grant lookup, revocation, or storage.
    validateAuthorizationPkce(this.provider.serverCapabilities, options.request, clientInfo);

    // If requested, collect existing grants for this user+client to revoke AFTER the new grant is created.
    // This avoids a data-loss window where the user has no grants if creation fails.
    let grantsToRevoke: string[] = [];
    // A registered client_id belongs to one installation, so its earlier grants are stale
    // and replacing them is the default. A CIMD client_id is the metadata document URL,
    // shared by every installation and connection of the client, and nothing in the
    // request tells them apart: a hosted client uses one https callback for all of its
    // connections, and a fixed loopback port is the same on every device. Its earlier
    // grants may be live, so the default is to keep them; the client revokes its own
    // (RFC 7009). A URL client_id stored in KV with CIMD off is a registered client.
    const isCimdClient =
      !!this.provider.options.clientIdMetadataDocumentEnabled && isClientIdMetadataDocumentUrl(clientId);
    if (options.revokeExistingGrants ?? !isCimdClient) {
      const readConcurrency = DEFAULT_REVOKE_EXISTING_GRANTS_BATCH_SIZE;
      grantsToRevoke = await this.findGrantIds(
        options.userId,
        (grant) =>
          grant.clientId === clientId && this.provider.shouldReplaceGrantForResource(grant.resource, effectiveResource),
        readConcurrency
      );
    }

    // Generate a unique grant ID
    const grantId = generateRandomString(16);

    // Encrypt the props data with a new key generated for this grant
    const { encryptedData, key: encryptionKey } = await encryptProps(options.props);

    // Get current timestamp
    const now = Math.floor(Date.now() / 1000);

    // Standard authorization code flow
    // Generate an authorization code with embedded user and grant IDs
    const authCodeSecret = generateRandomString(32);
    const authCode = `${options.userId}:${grantId}:${authCodeSecret}`;

    // Hash the authorization code
    const authCodeId = await hashSecret(authCode);

    // Wrap the encryption key with the auth code
    const authCodeWrappedKey = await wrapKeyWithToken(authCode, encryptionKey);

    // Store the grant with the auth code hash
    const grant: Grant = {
      id: grantId,
      clientId: options.request.clientId,
      userId: options.userId,
      scope: options.scope,
      metadata: options.metadata,
      encryptedProps: encryptedData,
      createdAt: now,
      authCodeId: authCodeId, // Store the auth code hash in the grant
      authCodeWrappedKey: authCodeWrappedKey, // Store the wrapped key
      // Store PKCE parameters if provided
      codeChallenge: options.request.codeChallenge,
      codeChallengeMethod: options.request.codeChallengeMethod,
      resource: effectiveResource,
      redirectUri: options.request.redirectUri,
    };

    // Store the grant with a key that includes the user ID
    const grantKey = `grant:${options.userId}:${grantId}`;

    // Set 10-minute TTL for the grant (will be extended when code is exchanged)
    const codeExpiresIn = 600; // 10 minutes
    await this.env.OAUTH_KV.put(
      grantKey,
      JSON.stringify(grant),
      grantPutOptions(grant, { expirationTtl: codeExpiresIn })
    );

    // Build the redirect URL for authorization code flow
    const redirectUrl = new URL(options.request.redirectUri);
    redirectUrl.searchParams.set('code', authCode);
    if (options.request.state) {
      redirectUrl.searchParams.set('state', options.request.state);
    }
    if (options.request.issuer) {
      redirectUrl.searchParams.set('iss', options.request.issuer);
    }

    // Revoke old grants AFTER the new grant is successfully stored
    try {
      await Promise.allSettled(grantsToRevoke.map((oldGrantId) => this.revokeGrant(oldGrantId, options.userId)));
    } catch {
      // Best-effort revocation — new grant is already stored, don't fail the authorization
    }

    return { redirectTo: redirectUrl.toString() };
  }

  /**
   * IDs of the user's grants that satisfy `matches`, judged from KV key metadata
   * wherever a grant carries it. Only grants written without metadata, by a version
   * before 1.0 or because theirs would not fit, are read, `readConcurrency` at a time.
   *
   * This runs on the interactive authorization path, where the pre-metadata cost of one
   * `get()` per grant broke re-authorization for a user with more grants than a Worker
   * has subrequests. The cost is now one `list()` per thousand grants plus one `get()`
   * per legacy grant, and every refresh rewrites its grant with metadata, so the legacy
   * share shrinks on its own.
   */
  private async findGrantIds(
    userId: string,
    matches: (grant: GrantKeyMetadata) => boolean,
    readConcurrency: number
  ): Promise<string[]> {
    const grantIds: string[] = [];
    for await (const grants of this.findGrants(userId, matches, readConcurrency)) {
      grantIds.push(...grants.map((grant) => grant.grantId));
    }
    return grantIds;
  }

  /**
   * Finds grants matching `matches`, for one user or, with `userId` undefined, for every user.
   * Metadata-carrying keys are matched without a read; legacy grants are read,
   * `readConcurrency` at a time. Matches are yielded as they are found (each page's metadata
   * matches, then each batch of reads), so a caller can act on them before the scan goes on.
   */
  private async *findGrants(
    userId: string | undefined,
    matches: (grant: GrantKeyMetadata) => boolean,
    readConcurrency: number
  ): AsyncGenerator<Array<{ userId: string; grantId: string }>> {
    const prefix = userId === undefined ? 'grant:' : `grant:${userId}:`;
    let cursor: string | undefined;
    do {
      const page = await this.env.OAUTH_KV.list<unknown>({ prefix, limit: MAX_KV_LIST_LIMIT, cursor });
      const toRead: Array<{ name: string; userId: string; grantId: string }> = [];
      const found: Array<{ userId: string; grantId: string }> = [];
      for (const key of page.keys) {
        const owner = parseGrantKey(key.name);
        // `grant:a:` also matches a legacy `grant:a:b:{grantId}` belonging to user `a:b`.
        if (!owner || (userId !== undefined && owner.userId !== userId)) continue;
        if (isGrantKeyMetadata(key.metadata)) {
          if (matches(key.metadata)) found.push(owner);
        } else {
          toRead.push({ name: key.name, ...owner });
        }
      }
      if (found.length > 0) yield found;
      for (let start = 0; start < toRead.length; start += readConcurrency) {
        const batch = toRead.slice(start, start + readConcurrency);
        const grants = await Promise.all(batch.map(({ name }) => this.env.OAUTH_KV.get<Grant>(name, { type: 'json' })));
        const read = batch.filter((_, index) => {
          const grant = grants[index];
          return grant !== null && matches(grant);
        });
        if (read.length > 0) yield read.map(({ userId, grantId }) => ({ userId, grantId }));
      }
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
  }

  /**
   * Creates a new OAuth client
   * @param clientInfo - Partial client information to create the client with
   * @returns A Promise resolving to the created client info
   */
  async createClient(clientInfo: Partial<ClientInfo>): Promise<ClientInfo> {
    const clientId = generateRandomString(16);

    // Determine token endpoint auth method
    const authMethodWasExplicit = clientInfo.tokenEndpointAuthMethod !== undefined;
    const tokenEndpointAuthMethod = clientInfo.tokenEndpointAuthMethod || 'client_secret_basic';
    const isPublicClient = tokenEndpointAuthMethod === 'none';

    // Create a new client object
    const newClient: StoredClientInfo = {
      clientId,
      redirectUris: clientInfo.redirectUris || [],
      clientName: clientInfo.clientName,
      logoUri: clientInfo.logoUri,
      clientUri: clientInfo.clientUri,
      policyUri: clientInfo.policyUri,
      tosUri: clientInfo.tosUri,
      jwksUri: clientInfo.jwksUri,
      i18n: clientInfo.i18n,
      contacts: clientInfo.contacts,
      grantTypes: clientInfo.grantTypes || [
        GrantType.AUTHORIZATION_CODE,
        GrantType.REFRESH_TOKEN,
        ...(this.provider.options.allowTokenExchangeGrant ? [GrantType.TOKEN_EXCHANGE] : []),
      ],
      responseTypes: clientInfo.responseTypes || ['code'],
      registrationDate: Math.floor(Date.now() / 1000),
      tokenEndpointAuthMethod,
      ...(authMethodWasExplicit ? { authMethodExplicit: true as const } : {}),
    };

    // Validate the redirect URIs as dynamic registration does, and the grant and response types
    // against what this server implements.
    validateRegisteredRedirectUris(newClient.redirectUris, this.provider.serverCapabilities);
    validateClientCapabilities(this.provider.serverCapabilities, {
      grantTypes: newClient.grantTypes!,
      responseTypes: newClient.responseTypes!,
      tokenEndpointAuthMethod,
    });

    // Only generate and store client secret for confidential clients
    let clientSecret: string | undefined;
    if (!isPublicClient) {
      clientSecret = generateRandomString(32);
      // Hash the client secret
      newClient.clientSecret = await hashSecret(clientSecret);
    }

    await this.env.OAUTH_KV.put(`client:${clientId}`, JSON.stringify(newClient));

    // Create the response object
    const clientResponse = toPublicClientInfo(newClient);

    // Return confidential clients with their unhashed secret
    if (!isPublicClient && clientSecret) {
      clientResponse.clientSecret = clientSecret; // Return original unhashed secret
    }

    return clientResponse;
  }

  /**
   * Lists all registered OAuth clients with pagination support
   * @param options - Optional pagination parameters (limit and cursor)
   * @returns A Promise resolving to the list result with items and optional cursor
   */
  async listClients(options?: ListOptions): Promise<ListResult<ClientInfo>> {
    // Prepare list options for KV
    const listOptions: { limit?: number; cursor?: string; prefix: string } = {
      prefix: 'client:',
    };

    if (options?.limit !== undefined) {
      listOptions.limit = options.limit;
    }

    if (options?.cursor !== undefined) {
      listOptions.cursor = options.cursor;
    }

    // Use the KV list() function to get client keys with pagination
    const response = await this.env.OAUTH_KV.list(listOptions);

    // Fetch all clients in parallel
    const clients: ClientInfo[] = [];
    const promises = response.keys.map(async (key: { name: string }) => {
      const clientId = key.name.substring('client:'.length);
      const client = await this.provider.getClient(this.env, clientId);
      if (client) {
        clients.push(toPublicClientInfo(client));
      }
    });

    await Promise.all(promises);

    // Return result with cursor if there are more results
    return {
      items: clients,
      cursor: response.list_complete ? undefined : response.cursor,
    };
  }

  /**
   * Updates an existing OAuth client
   * @param clientId - The ID of the client to update
   * @param updates - Partial client information with fields to update
   * @returns A Promise resolving to the updated client info, or null if not found
   */
  async updateClient(clientId: string, updates: Partial<ClientInfo>): Promise<ClientInfo | null> {
    // A CIMD client's metadata is its document's. A stored copy would do nothing while CIMD is on,
    // and would become the client if CIMD were later turned off.
    if (this.provider.options.clientIdMetadataDocumentEnabled && isClientIdMetadataDocumentUrl(clientId)) {
      throw new TypeError('Client ID Metadata Document clients are updated by changing their document');
    }
    const client = await this.provider.getClient(this.env, clientId);
    if (!client) {
      return null;
    }

    // New redirect URIs are held to the same policy as registration and createClient().
    if (updates.redirectUris !== undefined) {
      if (!Array.isArray(updates.redirectUris) || updates.redirectUris.length === 0) {
        throw new Error('redirectUris must not be empty');
      }
      validateRegisteredRedirectUris(updates.redirectUris, this.provider.serverCapabilities);
    }

    // Determine token endpoint auth method
    const authMethodWasExplicit = updates.tokenEndpointAuthMethod !== undefined;
    const authMethod = updates.tokenEndpointAuthMethod || client.tokenEndpointAuthMethod || 'client_secret_basic';
    const isPublicClient = authMethod === 'none';

    // Handle changes in auth method
    let secretToStore = client.clientSecret;
    let originalSecret: string | undefined = undefined;

    if (isPublicClient) {
      // Public clients don't have secrets
      secretToStore = undefined;
    } else if (updates.clientSecret) {
      // For confidential clients, handle secret updates if provided
      originalSecret = updates.clientSecret;
      secretToStore = await hashSecret(updates.clientSecret);
    }

    const updatedClient: StoredClientInfo = {
      ...client,
      ...updates,
      clientId: client.clientId, // Ensure clientId doesn't change
      tokenEndpointAuthMethod: authMethod, // Use determined auth method
      // This is internal provenance: callers cannot inject or remove it through
      // the public Partial<ClientInfo> update object.
      authMethodExplicit: authMethodWasExplicit ? true : client.authMethodExplicit,
    };

    if (
      updates.grantTypes !== undefined ||
      updates.responseTypes !== undefined ||
      updates.tokenEndpointAuthMethod !== undefined
    ) {
      validateClientCapabilities(this.provider.serverCapabilities, {
        grantTypes: updatedClient.grantTypes ?? [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN],
        responseTypes: updatedClient.responseTypes ?? ['code'],
        tokenEndpointAuthMethod: authMethod,
      });
    }

    // Only include client secret for confidential clients
    if (!isPublicClient && secretToStore) {
      updatedClient.clientSecret = secretToStore;
    } else {
      delete updatedClient.clientSecret;
    }

    // Preserve TTL for DCR clients: re-apply clientRegistrationTTL if configured
    if (client.registrationExpiresAt === undefined) {
      await this.env.OAUTH_KV.put(`client:${updatedClient.clientId}`, JSON.stringify(updatedClient));
    } else {
      await this.provider.putRegisteredClient(this.env, updatedClient, Math.floor(Date.now() / 1000));
    }

    // Create a response object
    const response = toPublicClientInfo(updatedClient);

    // For confidential clients, return unhashed secret if a new one was provided
    if (!isPublicClient && originalSecret) {
      response.clientSecret = originalSecret;
    }

    return response;
  }

  /**
   * Deletes an OAuth client and revokes all associated grants across all users.
   * @param clientId - The ID of the client to delete
   * @returns A Promise resolving when the deletion is confirmed.
   */
  async deleteClient(clientId: string): Promise<void> {
    // The client goes first: from here on it can't authenticate, authorize or refresh, even if
    // revoking its grants below fails partway. Calling deleteClient again finishes the job.
    await this.env.OAUTH_KV.delete(`client:${clientId}`);

    // Then its grants across all users, matched from key metadata (only legacy grants are read)
    // and revoked as they are found, so an attempt cut short by a subrequest limit still makes
    // progress. What's left is orphaned now that the client is gone: `purgeExpiredData` removes it.
    const grants = this.findGrants(
      undefined,
      (grant) => grant.clientId === clientId,
      DEFAULT_REVOKE_EXISTING_GRANTS_BATCH_SIZE
    );
    for await (const found of grants) {
      for (const { userId, grantId } of found) await this.revokeGrant(grantId, userId);
    }
  }

  /**
   * Lists all authorization grants for a specific user with pagination support
   * Returns a summary of each grant without sensitive information
   * @param userId - The ID of the user whose grants to list
   * @param options - Optional pagination parameters (limit and cursor)
   * @returns A Promise resolving to the list result with grant summaries and optional cursor
   */
  async listUserGrants(userId: string, options?: ListOptions): Promise<ListResult<GrantSummary>> {
    // Prepare list options for KV
    const listOptions: { limit?: number; cursor?: string; prefix: string } = {
      prefix: `grant:${userId}:`,
    };

    if (options?.limit !== undefined) {
      listOptions.limit = options.limit;
    }

    if (options?.cursor !== undefined) {
      listOptions.cursor = options.cursor;
    }

    // `grant:a:` also matches a legacy `grant:a:b:{grantId}` belonging to user `a:b`: never list it,
    // and don't return an empty page just because such keys filled it.
    const isOwn = (key: { name: string }) => !key.name.slice(listOptions.prefix.length).includes(':');
    let response = await this.env.OAUTH_KV.list(listOptions);
    let ownKeys = response.keys.filter(isOwn);
    while (ownKeys.length === 0 && !response.list_complete) {
      response = await this.env.OAUTH_KV.list({ ...listOptions, cursor: response.cursor });
      ownKeys = response.keys.filter(isOwn);
    }

    // Fetch all grants in parallel and convert to grant summaries
    const grantSummaries: GrantSummary[] = [];
    const promises = ownKeys.map(async (key: { name: string }) => {
      const grantData: Grant | null = await this.env.OAUTH_KV.get(key.name, { type: 'json' });
      if (grantData) {
        // Create a summary with only the public fields
        const summary: GrantSummary = {
          id: grantData.id,
          clientId: grantData.clientId,
          userId: grantData.userId,
          scope: grantData.scope,
          metadata: grantData.metadata,
          createdAt: grantData.createdAt,
          expiresAt: grantData.expiresAt,
          redirectUri: grantData.redirectUri,
          resource: grantData.resource,
        };
        grantSummaries.push(summary);
      }
    });

    await Promise.all(promises);

    // Return result with cursor if there are more results
    return {
      items: grantSummaries,
      cursor: response.list_complete ? undefined : response.cursor,
    };
  }

  /**
   * Revokes an authorization grant and all its associated access tokens
   * @param grantId - The ID of the grant to revoke
   * @param userId - The ID of the user who owns the grant
   * @returns A Promise resolving when the revocation is confirmed.
   */
  /** {@inheritDoc OAuthHelpers.describeConsent} */
  async describeConsent(authRequest: AuthRequest): Promise<ConsentDescription> {
    const client = await this.lookupClient(authRequest.clientId);
    const isCimd =
      !!this.provider.options.clientIdMetadataDocumentEnabled && isClientIdMetadataDocumentUrl(authRequest.clientId);
    return consent.describeConsent(client, authRequest, isCimd);
  }

  /** {@inheritDoc OAuthHelpers.isConsentRemembered} */
  isConsentRemembered(
    request: Request,
    authRequest: AuthRequest,
    remember: Pick<RememberConsentOptions, 'secret' | 'subject'>
  ): Promise<boolean> {
    return consent.isConsentRemembered(this.provider.consentCookies, request, authRequest, remember);
  }

  /** {@inheritDoc OAuthHelpers.beginConsent} */
  beginConsent(authRequest: AuthRequest): Promise<ConsentTransaction> {
    return consent.beginConsent(this.env.OAUTH_KV, this.provider.consentCookies, authRequest);
  }

  /** {@inheritDoc OAuthHelpers.approveConsent} */
  approveConsent(
    request: Request,
    handle: string,
    options?: { scope?: string[]; remember?: RememberConsentOptions }
  ): Promise<ApprovedConsent> {
    return consent.approveConsent(
      this.env.OAUTH_KV,
      this.provider.consentCookies,
      this.provider.options.scopesSupported,
      request,
      handle,
      options
    );
  }

  /** {@inheritDoc OAuthHelpers.denyConsent} */
  denyConsent(request: Request, handle: string, options?: { description?: string }): Promise<DeniedConsent> {
    return consent.denyConsent(this.env.OAUTH_KV, this.provider.consentCookies, request, handle, options);
  }

  /** {@inheritDoc OAuthHelpers.beginUpstream} */
  beginUpstream(
    authRequest: AuthRequest,
    options?: { data?: unknown; headers?: Headers }
  ): Promise<UpstreamTransaction> {
    return consent.beginUpstream(this.env.OAUTH_KV, this.provider.consentCookies, authRequest, options);
  }

  /** {@inheritDoc OAuthHelpers.finishUpstream} */
  finishUpstream<Data = unknown>(request: Request): Promise<ResumedUpstream<Data>> {
    return consent.finishUpstream<Data>(this.env.OAUTH_KV, this.provider.consentCookies, request);
  }

  async revokeGrant(grantId: string, userId: string): Promise<void> {
    // Construct the full grant key with user ID
    const grantKey = `grant:${userId}:${grantId}`;

    // Delete all access tokens associated with this grant
    const tokenPrefix = `token:${userId}:${grantId}:`;

    // Handle pagination to ensure we delete all tokens even if there are more than 1000
    let cursor: string | undefined;
    let allTokensDeleted = false;

    // Continue fetching and deleting tokens until we've processed all of them
    while (!allTokensDeleted) {
      const listOptions: { prefix: string; cursor?: string } = {
        prefix: tokenPrefix,
      };

      if (cursor) {
        listOptions.cursor = cursor;
      }

      const result = await this.env.OAUTH_KV.list(listOptions);

      // Delete each token in this batch
      if (result.keys.length > 0) {
        await Promise.all(
          result.keys.map((key: { name: string }) => {
            return this.env.OAUTH_KV.delete(key.name);
          })
        );
      }

      // Check if we need to fetch more tokens
      if (result.list_complete) {
        allTokensDeleted = true;
      } else {
        cursor = result.cursor;
      }
    }

    // After all tokens are deleted, delete the grant itself
    await this.env.OAUTH_KV.delete(grantKey);
  }

  /**
   * Decodes a token and returns token data with decrypted props
   * @param token - The token
   * @returns Promise resolving to token data with decrypted props, or null if token is invalid
   */
  async unwrapToken<T = any>(token: string): Promise<TokenSummary<T> | null> {
    return await this.provider.unwrapToken(token, this.env);
  }

  /**
   * Exchanges an existing access token for a new one with modified characteristics
   * Implements OAuth 2.0 Token Exchange (RFC 8693)
   * @param options - Options for token exchange including subject token and optional modifications
   * @returns Promise resolving to token response with new access token
   * @throws CimdFetchError when the grant's client ID is a CIMD URL whose document cannot be resolved
   */
  async exchangeToken(options: ExchangeTokenOptions): Promise<TokenResponse> {
    // Validate subject token first to get client info
    const tokenSummary = await this.unwrapToken(options.subjectToken);
    if (!tokenSummary) {
      throw new Error('Invalid or expired subject token');
    }

    // A Workload Authorization Grant token records a reserved client ID that is never a stored
    // client. This helper exchanges a token for the client it was issued to, so that ID stands in.
    const clientId = tokenSummary.grant.clientId;
    const clientInfo =
      clientId === WAG_CLIENT_ID
        ? { clientId, redirectUris: [], tokenEndpointAuthMethod: 'none' }
        : await this.lookupClient(clientId);
    if (!clientInfo) {
      throw new Error('Client not found');
    }

    // Perform the token exchange using the shared method
    // Errors will be thrown directly from exchangeToken with appropriate messages
    return await this.provider.exchangeToken(
      options.subjectToken,
      options.scope,
      options.aud,
      options.expiresIn,
      clientInfo,
      this.env
    );
  }

  async purgeExpiredData(options?: PurgeOptions): Promise<PurgeResult> {
    const batchSize = options?.batchSize ?? DEFAULT_PURGE_BATCH_SIZE;
    const purgeOrphanedGrants = options?.purgeOrphanedGrants !== false;
    const purgeExpiredGrants = options?.purgeExpiredGrants !== false;
    const purgeOrphanedTokens = options?.purgeOrphanedTokens !== false;
    const start = parsePurgeCursor(options?.cursor);
    const now = Math.floor(Date.now() / 1000);

    const result: PurgeResult = {
      grantsChecked: 0,
      grantsPurged: 0,
      tokensChecked: 0,
      tokensPurged: 0,
      done: false,
    };

    // Phase 1: Grant sweep
    if (start.phase === 'grants' && (purgeOrphanedGrants || purgeExpiredGrants)) {
      const knownGoodClients = new Set<string>();
      const knownMissingClients = new Set<string>();
      let grantCursor: string | undefined = start.kvCursor;
      let grantsDone = false;

      while (!grantsDone && result.grantsChecked < batchSize) {
        const listOptions: { prefix: string; cursor?: string; limit?: number } = {
          prefix: 'grant:',
          limit: Math.min(1000, batchSize - result.grantsChecked),
        };
        if (grantCursor) {
          listOptions.cursor = grantCursor;
        }

        const page = await this.env.OAUTH_KV.list(listOptions);

        for (const key of page.keys) {
          if (result.grantsChecked >= batchSize) break;
          result.grantsChecked++;

          const grantData: Grant | null = await this.env.OAUTH_KV.get(key.name, { type: 'json' });
          if (!grantData) continue;

          let shouldPurge = false;

          // Expiry check (defense-in-depth for KV TTL)
          if (purgeExpiredGrants && grantData.expiresAt !== undefined && now >= grantData.expiresAt) {
            shouldPurge = true;
          }

          // Orphan check: skip CIMD clients (URL-based client IDs not stored in KV) and Workload
          // Authorization Grants, whose reserved client ID is never a stored client.
          if (
            !shouldPurge &&
            purgeOrphanedGrants &&
            !isClientIdMetadataDocumentUrl(grantData.clientId) &&
            grantData.clientId !== WAG_CLIENT_ID
          ) {
            if (knownMissingClients.has(grantData.clientId)) {
              shouldPurge = true;
            } else if (!knownGoodClients.has(grantData.clientId)) {
              const client = await this.env.OAUTH_KV.get(`client:${grantData.clientId}`, { type: 'json' });
              if (client) {
                knownGoodClients.add(grantData.clientId);
              } else {
                knownMissingClients.add(grantData.clientId);
                shouldPurge = true;
              }
            }
          }

          if (shouldPurge) {
            await this.revokeGrant(grantData.id, grantData.userId);
            result.grantsPurged++;
          }
        }

        if (page.list_complete) {
          grantsDone = true;
        } else {
          grantCursor = page.cursor;
        }
      }

      // The budget ran out mid-sweep: resume the grants here next time.
      if (!grantsDone) {
        return { ...result, cursor: `grants:${grantCursor ?? ''}` };
      }
    }

    // Phase 2: Token sweep
    if (purgeOrphanedTokens) {
      const knownGoodGrants = new Set<string>();
      const knownMissingGrants = new Set<string>();
      let tokenCursor: string | undefined = start.phase === 'tokens' ? start.kvCursor : undefined;
      let tokensDone = false;

      while (!tokensDone && result.tokensChecked < batchSize) {
        const listOptions: { prefix: string; cursor?: string; limit?: number } = {
          prefix: 'token:',
          limit: Math.min(1000, batchSize - result.tokensChecked),
        };
        if (tokenCursor) {
          listOptions.cursor = tokenCursor;
        }

        const page = await this.env.OAUTH_KV.list(listOptions);

        for (const key of page.keys) {
          if (result.tokensChecked >= batchSize) break;
          result.tokensChecked++;

          const tokenData: Token | null = await this.env.OAUTH_KV.get(key.name, { type: 'json' });
          if (!tokenData) continue;

          const grantKey = `grant:${tokenData.userId}:${tokenData.grantId}`;

          if (knownMissingGrants.has(grantKey)) {
            await this.env.OAUTH_KV.delete(key.name);
            result.tokensPurged++;
          } else if (!knownGoodGrants.has(grantKey)) {
            const grantExists = await this.env.OAUTH_KV.get(grantKey);
            if (grantExists) {
              knownGoodGrants.add(grantKey);
            } else {
              knownMissingGrants.add(grantKey);
              await this.env.OAUTH_KV.delete(key.name);
              result.tokensPurged++;
            }
          }
        }

        if (page.list_complete) {
          tokensDone = true;
        } else {
          tokenCursor = page.cursor;
        }
      }

      if (!tokensDone) {
        return { ...result, cursor: `tokens:${tokenCursor ?? ''}` };
      }
    }

    result.done = true;
    return result;
  }
}

/**
 * Default export of the OAuth provider
 * This allows users to import the library and use it directly as in the example
 */
export default OAuthProvider;

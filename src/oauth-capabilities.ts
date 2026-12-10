const OAUTH_SCOPE_TOKEN_PATTERN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

export type AuthorizationErrorCode =
  | 'invalid_request'
  | 'invalid_target'
  | 'unauthorized_client'
  | 'access_denied'
  | 'unsupported_response_type'
  | 'invalid_scope'
  | 'server_error'
  | 'temporarily_unavailable';

export interface AuthorizationErrorOptions {
  /** Wire-safe OAuth authorization error description. */
  description: string;
  /** Exact registered redirect URI. Present only after client and redirect validation. */
  redirectUri?: string;
  /** Original client state, when supplied. */
  state?: string;
  /** Authorization server issuer for RFC 9207 error responses. */
  issuer?: string;
}

/**
 * The OAuth error redirect back to a client (RFC 6749 §4.1.2.1): `error`, an optional
 * `error_description`, the client's `state`, and `iss` (RFC 9207). Pass only a request the
 * library validated, from `parseAuthRequest()`, `finishUpstream()` or `approveConsent()`,
 * never one rebuilt from user input.
 *
 * ```ts
 * if (new URL(req.url).searchParams.get('error')) {
 *   return Response.redirect(authorizationErrorRedirect(original, 'access_denied'), 302);
 * }
 * ```
 */
export function authorizationErrorRedirect(
  request: { redirectUri: string; state?: string; issuer?: string },
  code: AuthorizationErrorCode,
  description?: string
): string {
  const redirect = new URL(request.redirectUri);
  // A registered redirect URI may carry its own query; never let a stale value stand in for ours.
  for (const key of ERROR_RESPONSE_PARAMETERS) redirect.searchParams.delete(key);
  redirect.searchParams.set('error', code);
  if (description) redirect.searchParams.set('error_description', description);
  if (request.state) redirect.searchParams.set('state', request.state);
  if (request.issuer) redirect.searchParams.set('iss', request.issuer);
  return redirect.href;
}

const ERROR_RESPONSE_PARAMETERS = ['error', 'error_description', 'error_uri', 'state', 'iss'];

/**
 * Expected authorization-request validation failure. Absence of `redirectUri`
 * means a caller MUST render locally and MUST NOT redirect.
 */
export class AuthorizationError extends Error {
  public readonly code: AuthorizationErrorCode;
  public readonly description: string;
  public readonly redirectUri?: string;
  public readonly state?: string;
  public readonly issuer?: string;
  /**
   * The ready-made error redirect back to the client, set only when a redirect is safe
   * (`redirectUri` was validated). Without it, render the error locally.
   */
  public readonly redirectTo?: string;

  constructor(code: AuthorizationErrorCode, options: AuthorizationErrorOptions) {
    super(options.description);
    this.name = 'AuthorizationError';
    this.code = code;
    this.description = options.description;
    this.redirectUri = options.redirectUri;
    this.state = options.state;
    this.issuer = options.issuer;
    this.redirectTo = options.redirectUri ? safeErrorRedirect(code, options) : undefined;
  }
}

/** The error redirect, or undefined when the registered URI can't be parsed: render locally then. */
function safeErrorRedirect(code: AuthorizationErrorCode, options: AuthorizationErrorOptions): string | undefined {
  try {
    return authorizationErrorRedirect(
      {
        redirectUri: options.redirectUri!,
        state: options.state,
        issuer: options.issuer,
      },
      code,
      options.description
    );
  } catch {
    return undefined;
  }
}

/** @internal Attach context after exact client redirect validation succeeds. */
export function withAuthorizationRedirect(
  error: AuthorizationError,
  redirectUri: string,
  state: string | undefined,
  issuer: string
): AuthorizationError {
  return new AuthorizationError(error.code, {
    description: error.description,
    redirectUri,
    state,
    issuer,
  });
}

/** PKCE transformation methods implemented by the authorization server. */
type PkceCodeChallengeMethod = 'plain' | 'S256';

export interface OAuthServerCapabilities {
  readonly grantTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly tokenEndpointAuthMethods: readonly string[];
  readonly codeChallengeMethods: readonly PkceCodeChallengeMethod[];
  /** Accept RFC 8252 private-use URI scheme redirects (native apps), beyond https and loopback http. */
  readonly allowPrivateUseRedirectUris: boolean;
}

interface ClientCapabilities {
  readonly grantTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly tokenEndpointAuthMethod: string;
}

/** Client-advertised capabilities parsed from OAuth client metadata. */
interface ClientMetadataCapabilities {
  readonly grantTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly tokenEndpointAuthMethod?: string;
  readonly tokenEndpointAuthMethodsSupported?: readonly string[];
}

export function buildOAuthServerCapabilities(options: {
  allowTokenExchangeGrant: boolean;
  enterpriseManagedAuthorization: boolean;
  /** Workload Authorization Grant; also served by the jwt-bearer grant type. */
  workloadAuthorizationGrant?: boolean;
  allowPrivateUseRedirectUris: boolean;
}): OAuthServerCapabilities {
  return {
    grantTypes: [
      'authorization_code',
      'refresh_token',
      ...(options.allowTokenExchangeGrant ? ['urn:ietf:params:oauth:grant-type:token-exchange'] : []),
      ...(options.enterpriseManagedAuthorization || options.workloadAuthorizationGrant
        ? ['urn:ietf:params:oauth:grant-type:jwt-bearer']
        : []),
    ],
    responseTypes: ['code'],
    tokenEndpointAuthMethods: ['client_secret_basic', 'client_secret_post', 'none'],
    codeChallengeMethods: ['S256'],
    allowPrivateUseRedirectUris: options.allowPrivateUseRedirectUris,
  };
}

export function validateClientCapabilities(server: OAuthServerCapabilities, client: ClientCapabilities): void {
  if (!server.tokenEndpointAuthMethods.includes(client.tokenEndpointAuthMethod)) {
    throw new Error(`Unsupported token_endpoint_auth_method: ${client.tokenEndpointAuthMethod}`);
  }

  const unsupportedGrant = client.grantTypes.find((grantType) => !server.grantTypes.includes(grantType));
  if (unsupportedGrant) throw new Error(`Unsupported grant_type: ${unsupportedGrant}`);

  const unsupportedResponse = client.responseTypes.find((responseType) => !server.responseTypes.includes(responseType));
  if (unsupportedResponse) throw new Error(`Unsupported response_type: ${unsupportedResponse}`);

  if (client.grantTypes.includes('authorization_code') !== client.responseTypes.includes('code')) {
    throw new Error('grant_types authorization_code and response_types code must be registered together');
  }
}

const SHARED_SECRET_TOKEN_ENDPOINT_AUTH_METHODS = new Set([
  'client_secret_basic',
  'client_secret_post',
  'client_secret_jwt',
]);

function negotiateTokenEndpointAuthMethod(options: {
  acceptedMethods: readonly string[];
  defaultMethod: string;
  preferredMethod: string | undefined;
  supportedMethods: readonly string[] | undefined;
  context: string;
}): string {
  const { acceptedMethods, defaultMethod, preferredMethod, supportedMethods, context } = options;
  if (preferredMethod !== undefined && supportedMethods !== undefined && !supportedMethods.includes(preferredMethod)) {
    throw new Error('token_endpoint_auth_method must be included in token_endpoint_auth_methods_supported');
  }

  const advertisedMethods = supportedMethods ?? [preferredMethod ?? defaultMethod];
  const effectiveMethod =
    preferredMethod !== undefined && acceptedMethods.includes(preferredMethod)
      ? preferredMethod
      : acceptedMethods.find((method) => advertisedMethods.includes(method));

  if (effectiveMethod !== undefined) return effectiveMethod;

  const advertised = [...new Set([...(preferredMethod === undefined ? [] : [preferredMethod]), ...advertisedMethods])];
  throw new Error(
    `${context} does not support an accepted token endpoint authentication method. ` +
      `Supported methods: ${acceptedMethods.join(', ')}. ` +
      `Client advertised: ${advertised.length > 0 ? advertised.join(', ') : '(none)'}`
  );
}

/** Asymmetric method a CIMD client may use when its document supplies usable keys. */
const PRIVATE_KEY_JWT = 'private_key_jwt';

/**
 * Every token endpoint authentication method a CIMD client may use with this server, in the
 * server's order of preference.
 *
 * A metadata document has no registration response, so the client learns nothing about which
 * method this server picked. It chooses one per request from this server's metadata. So every
 * method both sides support stays usable: a document that offers `none` and `private_key_jwt`
 * (ChatGPT's does) works with either, and a document that offers only `private_key_jwt` must
 * use it.
 */
function negotiateCimdTokenEndpointAuthMethods(
  server: OAuthServerCapabilities,
  preferredMethod: string | undefined,
  supportedMethods: readonly string[] | undefined,
  privateKeyJwt: boolean
): string[] {
  if (preferredMethod !== undefined && SHARED_SECRET_TOKEN_ENDPOINT_AUTH_METHODS.has(preferredMethod)) {
    throw new Error(`CIMD clients cannot use symmetric token endpoint authentication method: ${preferredMethod}`);
  }
  if (preferredMethod !== undefined && supportedMethods !== undefined && !supportedMethods.includes(preferredMethod)) {
    throw new Error('token_endpoint_auth_method must be included in token_endpoint_auth_methods_supported');
  }

  const acceptedMethods = [
    ...server.tokenEndpointAuthMethods.filter((method) => !SHARED_SECRET_TOKEN_ENDPOINT_AUTH_METHODS.has(method)),
    ...(privateKeyJwt ? [PRIVATE_KEY_JWT] : []),
  ];
  const advertisedMethods = supportedMethods ?? [preferredMethod ?? 'none'];
  const methods = acceptedMethods.filter((method) => advertisedMethods.includes(method));
  if (methods.length > 0) return methods;

  const advertised = [...new Set([...(preferredMethod === undefined ? [] : [preferredMethod]), ...advertisedMethods])];
  throw new Error(
    'CIMD client does not support an accepted token endpoint authentication method. ' +
      `Supported methods: ${acceptedMethods.join(', ')}. ` +
      `Client advertised: ${advertised.length > 0 ? advertised.join(', ') : '(none)'}`
  );
}

/**
 * Negotiates choice-valued authentication metadata and narrows requested grant
 * types to the subset this server implements. RFC 7591 §3.2.1 allows a server
 * to ignore unsupported requested values, and a client that asks for an extra
 * flow alongside the ones this server runs (VS Code declares
 * `urn:ietf:params:oauth:grant-type:device_code` next to authorization code
 * and refresh grants) is more useful registered for the supported subset than
 * refused outright. Response type validation stays strict: an unsupported
 * response_type is still a registration error, and so is a request whose
 * supported grant set ends up empty, because the client could then never
 * complete a flow.
 */
export function negotiateDynamicClientRegistrationCapabilities(
  server: OAuthServerCapabilities,
  client: ClientMetadataCapabilities
): { grantTypes: string[]; responseTypes: string[]; tokenEndpointAuthMethod: string } {
  const grantTypes = client.grantTypes.filter((grantType) => server.grantTypes.includes(grantType));
  if (grantTypes.length === 0) {
    throw new Error(`No supported grant types requested. This server supports: ${server.grantTypes.join(', ')}`);
  }
  const effective = {
    grantTypes,
    responseTypes: [...client.responseTypes],
    tokenEndpointAuthMethod: negotiateTokenEndpointAuthMethod({
      acceptedMethods: server.tokenEndpointAuthMethods,
      defaultMethod: 'client_secret_basic',
      preferredMethod: client.tokenEndpointAuthMethod,
      supportedMethods: client.tokenEndpointAuthMethodsSupported,
      context: 'Client',
    }),
  };

  validateClientCapabilities(server, effective);
  return effective;
}

/**
 * Selects the capabilities from a Client ID Metadata Document that this
 * authorization server supports. CIMD documents may advertise extension
 * capabilities alongside the flow used with this server, so unsupported grant
 * and response types are omitted from the effective client metadata instead of
 * invalidating an otherwise usable client.
 *
 * The effective subset is still checked for grant/response consistency, and
 * token endpoint authentication must have a mutually supported method.
 */
export function negotiateCimdClientCapabilities(
  server: OAuthServerCapabilities,
  client: ClientMetadataCapabilities,
  options: {
    /** Whether the document supplies keys and an algorithm this server can verify `private_key_jwt` with. */
    readonly privateKeyJwt: boolean;
  } = { privateKeyJwt: false }
): {
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: string;
  tokenEndpointAuthMethods: string[];
} {
  const tokenEndpointAuthMethods = negotiateCimdTokenEndpointAuthMethods(
    server,
    client.tokenEndpointAuthMethod,
    client.tokenEndpointAuthMethodsSupported,
    options.privateKeyJwt
  );
  const effective = {
    grantTypes: client.grantTypes.filter((grantType) => server.grantTypes.includes(grantType)),
    responseTypes: client.responseTypes.filter((responseType) => server.responseTypes.includes(responseType)),
    // The weakest usable method is the client's recorded method, so a client that may present
    // `none` is held to the public-client rules (PKCE) on every request.
    tokenEndpointAuthMethod: tokenEndpointAuthMethods[0],
    tokenEndpointAuthMethods,
  };

  validateClientCapabilities(
    { ...server, tokenEndpointAuthMethods: [...server.tokenEndpointAuthMethods, PRIVATE_KEY_JWT] },
    effective
  );
  return effective;
}

export function validateAuthorizationResponseType(
  server: OAuthServerCapabilities,
  responseType: string,
  clientResponseTypes: readonly string[] | undefined
): void {
  if (!responseType) {
    throw new AuthorizationError('invalid_request', { description: 'response_type is required' });
  }
  if (!server.responseTypes.includes(responseType)) {
    throw new AuthorizationError('unsupported_response_type', {
      description: `The authorization server does not support response_type ${responseType}`,
    });
  }
  if (!(clientResponseTypes ?? ['code']).includes(responseType)) {
    throw new AuthorizationError('unauthorized_client', {
      description: `The client is not registered for response_type ${responseType}`,
    });
  }
}

/** Parse a PKCE method, applying RFC 7636's default of `plain`. */
export function normalizePkceCodeChallengeMethod(method: string | undefined): PkceCodeChallengeMethod {
  const effectiveMethod = method ?? 'plain';
  if (effectiveMethod !== 'plain' && effectiveMethod !== 'S256') {
    throw new AuthorizationError('invalid_request', {
      description: `Unsupported PKCE code_challenge_method: ${effectiveMethod}`,
    });
  }
  return effectiveMethod;
}

/** Require a syntactically valid PKCE method that the server advertises. */
export function validatePkceCodeChallengeMethod(
  server: OAuthServerCapabilities,
  method: string | undefined
): PkceCodeChallengeMethod {
  const effectiveMethod = normalizePkceCodeChallengeMethod(method);
  if (!server.codeChallengeMethods.includes(effectiveMethod)) {
    throw new AuthorizationError('invalid_request', {
      description: 'The plain PKCE method is not allowed. Use S256 instead.',
    });
  }
  return effectiveMethod;
}

/** Validate authorization-request PKCE against server and client capabilities. */
export function validateAuthorizationPkce(
  server: OAuthServerCapabilities,
  request: {
    readonly responseType: string;
    readonly codeChallenge?: string;
    readonly codeChallengeMethod?: string;
  },
  client: Pick<ClientCapabilities, 'tokenEndpointAuthMethod'>
): void {
  if (request.codeChallenge) {
    validatePkceCodeChallengeMethod(server, request.codeChallengeMethod);
    return;
  }
  if (request.codeChallengeMethod) {
    throw new AuthorizationError('invalid_request', {
      description: 'PKCE code_challenge is required when code_challenge_method is provided.',
    });
  }
  if (request.responseType === 'code' && client.tokenEndpointAuthMethod === 'none') {
    throw new AuthorizationError('invalid_request', {
      description: 'Public clients must use PKCE with the authorization code flow.',
    });
  }
}

export function validateAuthorizationServerScopes(scopes: readonly string[] | undefined): void {
  if (!scopes) return;
  if (scopes.some((scope) => !isValidOAuthScopeToken(scope))) {
    throw new TypeError('scopesSupported must contain valid OAuth scope tokens');
  }
  if (new Set(scopes).size !== scopes.length) {
    throw new TypeError('scopesSupported must not contain duplicate values');
  }
}

export function isValidOAuthScopeToken(scopeToken: string): boolean {
  return OAUTH_SCOPE_TOKEN_PATTERN.test(scopeToken);
}

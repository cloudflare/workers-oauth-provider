import { describe, it, expect, expectTypeOf, beforeEach, vi, afterEach } from 'vitest';
import { version } from '../package.json';
import {
  AuthorizationError,
  authorizationErrorRedirect,
  CimdFetchError,
  ExternalTokenError,
  OAuthError,
  OAuthAuthorizationServer,
  OAuthProvider as BaseOAuthProvider,
  type OAuthHelpers,
  type OAuthProviderOptions,
  type OAuthTokenErrorCode,
  type ResolveExternalTokenResult,
  type EmaIdJagClaims,
  type EmaOptions,
  type EmaReplayStore,
  type EmaTokenIssuedEvent,
  type Grant,
  type Token,
  OAuthResourceServer,
  insufficientScope,
  type OAuthResourceAuth,
  type OAuthResourceContext,
  type OAuthResourceMetadata,
} from '../src/oauth-provider';
import { isJwtAlgorithmAvailable } from '../src/ema/signature';
import type { ExecutionContext } from '@cloudflare/workers-types';
// We're importing WorkerEntrypoint from our mock implementation
// The actual import is mocked in setup.ts
import { WorkerEntrypoint } from 'cloudflare:workers';
import {
  MockExecutionContext,
  MockKV,
  TestApiHandler,
  createMockEnv,
  createMockRequest,
  testDefaultHandler,
  type TestEnv,
} from './test-helpers';

const TEST_RESOURCE = 'https://example.com';

type TestProviderOptions<Env> = Omit<OAuthProviderOptions<Env>, 'resourceMetadata'> & {
  resourceMetadata?: Partial<OAuthProviderOptions<Env>['resourceMetadata']>;
};

/** Supply the canonical resource required by 1.0 unless a test overrides it. */
class OAuthProvider<Env = Cloudflare.Env> extends BaseOAuthProvider<Env> {
  constructor(options: TestProviderOptions<Env>) {
    const { resourceMetadata, ...providerOptions } = options;
    super({
      ...providerOptions,
      resourceMetadata: {
        resource: TEST_RESOURCE,
        ...resourceMetadata,
      },
    });
  }
}

type TestJsonWebKey = JsonWebKey & {
  kid?: string;
  alg?: string;
  use?: string;
  key_ops?: string[];
};

// Asserts a response carries the RFC 6749 §5.1 no-cache headers
function expectNoCacheHeaders(response: Response): void {
  expect(response.headers.get('Cache-Control')).toBe('no-store');
  expect(response.headers.get('Pragma')).toBe('no-cache');
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function jsonToBase64Url(value: Record<string, unknown>): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function createRsaJwtKey(kid = 'test-key'): Promise<{ privateKey: CryptoKey; publicJwk: TestJsonWebKey }> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as TestJsonWebKey;
  return {
    privateKey: keyPair.privateKey,
    publicJwk: {
      ...publicJwk,
      kid,
      alg: 'RS256',
      use: 'sig',
      key_ops: ['verify'],
    },
  };
}

async function createEcJwtKey(kid = 'ec-key'): Promise<{ privateKey: CryptoKey; publicJwk: TestJsonWebKey }> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as TestJsonWebKey;
  return {
    privateKey: keyPair.privateKey,
    publicJwk: {
      ...publicJwk,
      kid,
      alg: 'ES256',
      use: 'sig',
      key_ops: ['verify'],
    },
  };
}

async function signJwt(
  privateKey: CryptoKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {}
): Promise<string> {
  const jwtHeader = { alg: 'RS256', typ: 'oauth-id-jag+jwt', kid: 'test-key', ...header };
  const encodedHeader = jsonToBase64Url(jwtHeader);
  const encodedClaims = jsonToBase64Url(claims);
  const signingInput = `${encodedHeader}.${encodedClaims}`;
  const signAlgorithm = jwtHeader.alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'RSASSA-PKCS1-v1_5' };
  const signature = await crypto.subtle.sign(signAlgorithm, privateKey, new TextEncoder().encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

describe('OAuthProvider', () => {
  let oauthProvider: OAuthProvider<TestEnv>;
  let mockEnv: TestEnv;
  let mockCtx: MockExecutionContext;

  beforeEach(() => {
    // Reset mocks before each test
    vi.resetAllMocks();

    // Create fresh instances for each test
    mockEnv = createMockEnv();
    mockCtx = new MockExecutionContext();

    // Create OAuth provider with test configuration
    oauthProvider = new OAuthProvider({
      apiRoute: ['/api/', 'https://example.com/v2/'],
      apiHandler: TestApiHandler,
      defaultHandler: testDefaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['read', 'write', 'profile'],
      accessTokenTTL: 3600,
      allowTokenExchangeGrant: true, // Enable token exchange for tests
    });
  });

  afterEach(() => {
    // Clean up KV storage and any spies (such as a moved clock) after each test
    mockEnv.OAUTH_KV.clear();
    vi.restoreAllMocks();
  });

  describe('API Route Configuration', () => {
    it('should support multi-handler configuration with apiHandlers', async () => {
      // Create handler classes for different API routes
      class UsersApiHandler extends WorkerEntrypoint<TestEnv> {
        fetch(request: Request) {
          return new Response('Users API response', { status: 200 });
        }
      }

      class DocumentsApiHandler extends WorkerEntrypoint<TestEnv> {
        fetch(request: Request) {
          return new Response('Documents API response', { status: 200 });
        }
      }

      // Create provider with multi-handler configuration
      const providerWithMultiHandler = new OAuthProvider({
        apiHandlers: {
          '/api/users/': UsersApiHandler,
          '/api/documents/': DocumentsApiHandler,
        },
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register', // Important for registering clients in the test
        scopesSupported: ['read', 'write'],
      });

      // Create a client and get an access token
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await providerWithMultiHandler.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const clientId = client.client_id;
      const clientSecret = client.client_secret;
      const redirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithMultiHandler.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithMultiHandler.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      const accessToken = tokens.access_token;

      // Make requests to different API routes
      const usersApiRequest = createMockRequest('https://example.com/api/users/profile', 'GET', {
        Authorization: `Bearer ${accessToken}`,
      });

      const documentsApiRequest = createMockRequest('https://example.com/api/documents/list', 'GET', {
        Authorization: `Bearer ${accessToken}`,
      });

      // Request to Users API should be handled by UsersApiHandler
      const usersResponse = await providerWithMultiHandler.fetch(usersApiRequest, mockEnv, mockCtx);
      expect(usersResponse.status).toBe(200);
      expect(await usersResponse.text()).toBe('Users API response');

      // Request to Documents API should be handled by DocumentsApiHandler
      const documentsResponse = await providerWithMultiHandler.fetch(documentsApiRequest, mockEnv, mockCtx);
      expect(documentsResponse.status).toBe(200);
      expect(await documentsResponse.text()).toBe('Documents API response');
    });

    it('should throw an error when both single-handler and multi-handler configs are provided', () => {
      expect(() => {
        new OAuthProvider({
          apiRoute: '/api/',
          apiHandler: {
            fetch: () => Promise.resolve(new Response()),
          },
          apiHandlers: {
            '/api/users/': {
              fetch: () => Promise.resolve(new Response()),
            },
          },
          defaultHandler: testDefaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
        });
      }).toThrow('Cannot use both apiRoute/apiHandler and apiHandlers');
    });

    it('should throw an error when neither single-handler nor multi-handler config is provided', () => {
      expect(() => {
        new OAuthProvider({
          // Intentionally omitting apiRoute and apiHandler and apiHandlers
          defaultHandler: testDefaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
        });
      }).toThrow('Must provide either apiRoute + apiHandler OR apiHandlers');
    });

    it('should throw when accessTokenTTL is below the 60-second KV minimum', () => {
      expect(() => {
        new OAuthProvider({
          apiRoute: '/api/',
          apiHandler: { fetch: () => Promise.resolve(new Response()) },
          defaultHandler: testDefaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          accessTokenTTL: 30,
        });
      }).toThrow('accessTokenTTL must be an integer of at least 60 seconds');
    });

    it('should allow accessTokenTTL exactly at the 60-second minimum', () => {
      expect(() => {
        new OAuthProvider({
          apiRoute: '/api/',
          apiHandler: { fetch: () => Promise.resolve(new Response()) },
          defaultHandler: testDefaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          accessTokenTTL: 60,
        });
      }).not.toThrow();
    });

    it.each([
      [[''], 'scopesSupported must contain valid OAuth scope tokens'],
      [['scope with spaces'], 'scopesSupported must contain valid OAuth scope tokens'],
      [['read', 'read'], 'scopesSupported must not contain duplicate values'],
    ])('should reject invalid authorization server scopes: %j', (scopesSupported, message) => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: '/api/',
            apiHandler: { fetch: () => Promise.resolve(new Response()) },
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            scopesSupported,
          })
      ).toThrow(message);
    });
  });

  describe('OAuth Metadata Discovery', () => {
    it('should return correct metadata at .well-known/oauth-authorization-server', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-authorization-server');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);

      const metadata = await response.json<any>();
      expect(metadata.issuer).toBe('https://example.com');
      expect(metadata.authorization_endpoint).toBe('https://example.com/authorize');
      expect(metadata.token_endpoint).toBe('https://example.com/oauth/token');
      expect(metadata.protected_resources).toEqual(['https://example.com']);
      expect(metadata.registration_endpoint).toBe('https://example.com/oauth/register');
      expect(metadata.scopes_supported).toEqual(['read', 'write', 'profile']);
      expect(metadata.response_types_supported).toEqual(['code']);
      expect(metadata.grant_types_supported).toContain('authorization_code');
      expect(metadata.grant_types_supported).not.toContain('implicit');
      expect(metadata.code_challenge_methods_supported).toContain('S256');
      expect(metadata.authorization_response_iss_parameter_supported).toBe(true);
      expect(metadata.response_modes_supported).toEqual(['query']);
    });

    it('should advertise only S256 PKCE by default', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-authorization-server');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect((await response.json<any>()).code_challenge_methods_supported).toEqual(['S256']);
    });

    it('rejects the removed allowPlainPKCE option at construction', () => {
      const options = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
      };
      expect(() => new OAuthProvider({ ...options, allowPlainPKCE: true } as typeof options)).toThrow(
        'allowPlainPKCE has been removed: MCP and OAuth 2.1 clients use S256 PKCE.'
      );
      expect(() => new OAuthProvider({ ...options, allowPlainPKCE: false } as typeof options)).not.toThrow();
    });
  });

  describe('Protected Resource Metadata (RFC 9728)', () => {
    it('should return configured canonical metadata at .well-known/oauth-protected-resource', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-protected-resource');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);

      const metadata = await response.json<any>();
      expect(metadata.resource).toBe('https://example.com');
      expect(metadata.authorization_servers).toEqual(['https://example.com']);
      expect(metadata.scopes_supported).toBeUndefined();
      expect(metadata.bearer_methods_supported).toEqual(['header']);
      expect(metadata.resource_name).toBeUndefined();
    });

    it('should use custom resourceMetadata when provided', async () => {
      const customProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resourceMetadata: {
          resource: 'https://api.example.com',
          authorization_servers: ['https://auth.example.com'],
          scopes_supported: ['custom:read', 'offline_access', 'custom:write', 'custom:read'],
          bearer_methods_supported: ['header'],
          resource_name: 'Example API',
        },
      });

      const request = createMockRequest('https://api.example.com/.well-known/oauth-protected-resource');
      const response = await customProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);

      const metadata = await response.json<any>();
      expect(metadata.resource).toBe('https://api.example.com');
      expect(metadata.authorization_servers).toEqual(['https://auth.example.com']);
      expect(metadata.scopes_supported).toEqual(['custom:read', 'custom:write']);
      expect(metadata.bearer_methods_supported).toEqual(['header']);
      expect(metadata.resource_name).toBe('Example API');
    });

    it('should require canonical lowercase scheme and host spelling', () => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/api/'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource: 'HTTPS://RESOURCE.EXAMPLE.COM:8443/Mcp?Tenant=A' },
          })
      ).toThrow('resourceMetadata.resource must use a lowercase scheme and lowercase host');
    });

    it('accepts http resource and issuer identifiers on loopback hosts for local development', async () => {
      const resource = 'http://localhost:8787/mcp';
      const authorizationServers = ['http://127.0.0.1:8787', 'http://[::1]:8787'];
      const provider = new OAuthProvider({
        apiRoute: ['/mcp'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource, authorization_servers: authorizationServers },
      });
      const metadata = await provider.fetch(
        createMockRequest('http://localhost:8787/.well-known/oauth-protected-resource/mcp'),
        mockEnv,
        mockCtx
      );

      expect(metadata.status).toBe(200);
      await expect(metadata.json()).resolves.toMatchObject({ resource, authorization_servers: authorizationServers });
    });

    it.each([
      'http://mcp.example.com/mcp',
      'http://localhost.example.com/mcp',
      'http://127.0.0.1.example.com/mcp',
      'http://[::2]/mcp',
    ])('rejects the http resource identifier %s because its host is not loopback', (resource) => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/mcp'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource },
          })
      ).toThrow('resourceMetadata.resource is required and must be an absolute HTTPS URI');
    });

    it('rejects an http authorization server issuer on a non-loopback host', () => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/mcp'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: {
              resource: 'https://mcp.example.com/mcp',
              authorization_servers: ['http://auth.example.com'],
            },
          })
      ).toThrow('resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs');
    });

    it('should preserve case in the configured path and query', async () => {
      const resource = 'https://resource.example.com/Mcp?Tenant=A';
      const provider = new OAuthProvider({
        apiRoute: ['/Mcp'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource },
      });
      const metadata = await provider.fetch(
        createMockRequest('https://resource.example.com/.well-known/oauth-protected-resource/Mcp?Tenant=A'),
        mockEnv,
        mockCtx
      );

      await expect(metadata.json()).resolves.toMatchObject({ resource });
    });

    it('should return protected resource metadata only at its canonical well-known URL', async () => {
      const resource = 'https://resource.example.com/mcp?tenant=a';
      const provider = new OAuthProvider({
        apiRoute: ['/mcp'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource },
      });
      const canonical = 'https://resource.example.com/.well-known/oauth-protected-resource/mcp?tenant=a';

      expect((await provider.fetch(createMockRequest(canonical), mockEnv, mockCtx)).status).toBe(200);
      for (const alias of [
        'https://alias.example.com/.well-known/oauth-protected-resource/mcp?tenant=a',
        'https://resource.example.com/.well-known/oauth-protected-resource/other?tenant=a',
        'https://resource.example.com/.well-known/oauth-protected-resource/mcp',
        'https://resource.example.com/.well-known/oauth-protected-resource/mcp?tenant=b',
      ]) {
        expect((await provider.fetch(createMockRequest(alias), mockEnv, mockCtx)).status).toBe(404);
      }
    });

    it.each<[string, Partial<OAuthProviderOptions['resourceMetadata']>, string]>([
      [
        'an empty authorization server list',
        { authorization_servers: [] },
        'resourceMetadata.authorization_servers must contain at least one issuer',
      ],
      [
        'an insecure authorization server issuer',
        { authorization_servers: ['http://auth.example.com'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with a query',
        { authorization_servers: ['https://auth.example.com?tenant=a'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with an empty fragment',
        { authorization_servers: ['https://auth.example.com/#'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with userinfo',
        { authorization_servers: ['https://user:password@auth.example.com'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with an explicit default port',
        { authorization_servers: ['https://auth.example.com:443'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with dot segments',
        { authorization_servers: ['https://auth.example.com/a/../issuer'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an issuer with uppercase scheme or host',
        { authorization_servers: ['HTTPS://AUTH.EXAMPLE.COM'] },
        'resourceMetadata.authorization_servers must contain valid HTTPS issuer URLs',
      ],
      [
        'an invalid resource identifier',
        { resource: 'mcp.example.com' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'an empty resource identifier',
        { resource: '' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'an insecure HTTP resource identifier',
        { resource: 'http://resource.example.com' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'a resource identifier with an empty fragment',
        { resource: 'https://resource.example.com/#' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'a repaired missing-slashes resource identifier',
        { resource: 'https:resource.example.com/mcp' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'a backslash resource identifier',
        { resource: 'https://resource.example.com\\mcp' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'a quote in the resource identifier',
        { resource: 'https://resource.example.com/"mcp' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'a control character in the resource identifier',
        { resource: 'https://resource.example.com/mcp\n' },
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment',
      ],
      [
        'dot segments in the resource identifier',
        { resource: 'https://resource.example.com/a/../mcp' },
        'resourceMetadata.resource must use canonical URL serialization',
      ],
      [
        'encoded dot segments in the resource identifier',
        { resource: 'https://resource.example.com/%2e%2e/mcp' },
        'resourceMetadata.resource must use canonical URL serialization',
      ],
      [
        'an explicit default port in the resource identifier',
        { resource: 'https://resource.example.com:443/mcp' },
        'resourceMetadata.resource must use canonical URL serialization',
      ],
      [
        'an empty path before the resource query',
        { resource: 'https://resource.example.com?tenant=a' },
        'resourceMetadata.resource must use canonical URL serialization',
      ],
      [
        'userinfo in the resource identifier',
        { resource: 'https://user:password@resource.example.com/mcp' },
        'resourceMetadata.resource must use canonical URL serialization',
      ],
      [
        'an invalid scope token',
        { scopes_supported: ['scope with spaces'] },
        'requiredScopes (or the deprecated resourceMetadata.scopes_supported) must contain valid OAuth scope tokens',
      ],
      [
        'an unsupported bearer method',
        { bearer_methods_supported: ['body'] },
        "resourceMetadata.bearer_methods_supported only supports 'header'",
      ],
    ])('should reject protected resource metadata with %s', (_label, resourceMetadata, message) => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/api/'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata,
          })
      ).toThrow(message);
    });

    it('should require resourceMetadata.resource at type and runtime', () => {
      const optionsWithoutResource = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: {},
      };

      // @ts-expect-error resourceMetadata.resource is required in the public 1.0 options type.
      const invalidTypedOptions: OAuthProviderOptions<TestEnv> = optionsWithoutResource;
      expect(() => new BaseOAuthProvider(invalidTypedOptions)).toThrow(
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment'
      );
    });

    it('should require the top-level resourceMetadata object at type and runtime', () => {
      const optionsWithoutMetadata = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
      };

      // @ts-expect-error resourceMetadata is required in the public 1.0 options type.
      const invalidTypedOptions: OAuthProviderOptions<TestEnv> = optionsWithoutMetadata;
      expect(() => new BaseOAuthProvider(invalidTypedOptions)).toThrow(
        'resourceMetadata.resource is required and must be an absolute HTTPS URI without a fragment'
      );
    });

    it('takes a resource baseline from requiredScopes, and refuses it with the deprecated field too', async () => {
      const options = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write', 'offline_access'],
      };
      const provider = new OAuthProvider({
        ...options,
        resourceMetadata: { resource: 'https://api.example.com' },
        requiredScopes: ['read'],
      });
      const metadata = await (
        await provider.fetch(
          createMockRequest('https://api.example.com/.well-known/oauth-protected-resource'),
          mockEnv,
          mockCtx
        )
      ).json<any>();
      expect(metadata.scopes_supported).toEqual(['read']);
      const challenge = await provider.fetch(createMockRequest('https://api.example.com/api/x'), mockEnv, mockCtx);
      expect(challenge.headers.get('WWW-Authenticate')).toContain('scope="read"');

      expect(
        () =>
          new OAuthProvider({
            ...options,
            resourceMetadata: { resource: 'https://api.example.com', scopes_supported: ['read'] },
            requiredScopes: ['read'],
          })
      ).toThrow('Set requiredScopes only: resourceMetadata.scopes_supported is deprecated in its favour');
    });

    it('should not infer protected resource requirements from authorization server scopes', async () => {
      const providerWithPartialMetadata = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'offline_access', 'write'],
        resourceMetadata: {
          resource: 'https://api.example.com',
        },
      });

      const resourceResponse = await providerWithPartialMetadata.fetch(
        createMockRequest('https://api.example.com/.well-known/oauth-protected-resource'),
        mockEnv,
        mockCtx
      );
      const resourceMetadata = await resourceResponse.json<any>();
      expect(resourceMetadata.resource).toBe('https://api.example.com');
      expect(resourceMetadata.authorization_servers).toEqual(['https://api.example.com']);
      expect(resourceMetadata.scopes_supported).toBeUndefined();

      const authorizationServerResponse = await providerWithPartialMetadata.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const authorizationServerMetadata = await authorizationServerResponse.json<any>();
      expect(authorizationServerMetadata.scopes_supported).toEqual(['read', 'offline_access', 'write']);
    });

    it('should include explicit resource scopes but not offline_access in bearer challenges', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['admin'],
        resourceMetadata: {
          scopes_supported: ['read', 'offline_access', 'write', 'read'],
        },
      });

      const response = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer invalid-token',
        }),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).toContain('scope="read write"');
      expect(response.headers.get('WWW-Authenticate')).not.toContain('offline_access');
      expect(response.headers.get('WWW-Authenticate')).not.toContain('admin');
    });

    it('should keep missing-credential challenges error-free while providing explicit resource scopes', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: {
          scopes_supported: ['read', 'offline_access', 'read'],
        },
      });

      const response = await provider.fetch(createMockRequest('https://example.com/api/test'), mockEnv, mockCtx);
      const challenge = response.headers.get('WWW-Authenticate');

      expect(response.status).toBe(401);
      expect(challenge).toContain('scope="read"');
      expect(challenge).not.toContain('offline_access');
      expect(challenge).not.toContain('error=');
      expect(await response.text()).toBe('');
    });

    it('should omit challenge scopes when only authorization server scopes are configured', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write', 'admin'],
      });

      const response = await provider.fetch(createMockRequest('https://example.com/api/test'), mockEnv, mockCtx);

      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).not.toContain('scope=');
      expect(response.headers.get('WWW-Authenticate')).not.toContain('error=');
    });

    it('should add CORS headers to protected resource metadata endpoint', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-protected-resource', 'GET', {
        Origin: 'https://client.example.com',
      });

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://client.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Max-Age')).toBe('86400');
    });

    it('should derive authorization_servers from tokenEndpoint origin for cross-origin auth', async () => {
      const crossOriginProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: 'https://auth.example.com/authorize',
        tokenEndpoint: 'https://auth.example.com/oauth/token',
        scopesSupported: ['read', 'write'],
      });

      const request = createMockRequest('https://example.com/.well-known/oauth-protected-resource');
      const response = await crossOriginProvider.fetch(request, mockEnv, mockCtx);

      const metadata = await response.json<any>();
      expect(metadata.resource).toBe(TEST_RESOURCE);
      expect(metadata.authorization_servers).toEqual(['https://auth.example.com']);
    });

    it('should handle OPTIONS preflight for protected resource metadata endpoint', async () => {
      const preflightRequest = createMockRequest(
        'https://example.com/.well-known/oauth-protected-resource',
        'OPTIONS',
        {
          Origin: 'https://spa.example.com',
          'Access-Control-Request-Method': 'GET',
        }
      );

      const response = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://spa.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Max-Age')).toBe('86400');
      expect(response.headers.get('Content-Length')).toBe('0');
    });

    it('should reject a metadata URL with a path suffix not present in the canonical resource', async () => {
      const request = createMockRequest('https://api.example.com/.well-known/oauth-protected-resource/mcp');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(404);
    });

    it('should reject a nested alias of the canonical metadata URL', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-protected-resource/api/v1/mcp');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(404);
    });

    it('answers OPTIONS preflight with 204 across the protected-resource metadata namespace', async () => {
      const preflightRequest = createMockRequest(
        'https://example.com/.well-known/oauth-protected-resource/mcp',
        'OPTIONS',
        {
          Origin: 'https://spa.example.com',
          'Access-Control-Request-Method': 'GET',
        }
      );

      const response = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://spa.example.com');
    });

    it('should reject a path-suffixed alias for an origin canonical resource', async () => {
      const customProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resourceMetadata: {
          resource: 'https://api.example.com',
        },
      });

      const request = createMockRequest('https://example.com/.well-known/oauth-protected-resource/mcp');
      const response = await customProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(404);
    });
  });

  describe('Client Registration', () => {
    function registerMetadata(metadata: Record<string, unknown> = {}): Promise<Response> {
      return oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Metadata Client',
            ...metadata,
          })
        ),
        mockEnv,
        mockCtx
      );
    }

    it('disallowPublicClientRegistration registers a secret method when one is on offer and refuses none alone', async () => {
      const reasons: string[] = [];
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        disallowPublicClientRegistration: true,
        onError: ({ internal }) => {
          reasons.push(internal.reason);
        },
      });
      const register = (metadata: Record<string, unknown>) =>
        provider.fetch(
          createMockRequest(
            'https://example.com/oauth/register',
            'POST',
            { 'Content-Type': 'application/json' },
            JSON.stringify({ redirect_uris: ['https://client.example.com/callback'], ...metadata })
          ),
          mockEnv,
          mockCtx
        );

      // Only `none`: refused.
      const publicOnly = await register({ token_endpoint_auth_method: 'none' });
      expect(publicOnly.status).toBe(400);
      expect(await publicOnly.json<any>()).toMatchObject({
        error: 'invalid_client_metadata',
        error_description: 'Public client registration is not allowed',
      });
      expect(reasons).toEqual(['public_client_forbidden']);

      // Prefers `none` but also supports a secret method: registered with the secret method.
      const either = await register({
        token_endpoint_auth_method: 'none',
        token_endpoint_auth_methods_supported: ['none', 'client_secret_basic'],
      });
      expect(either.status).toBe(201);
      expect(await either.json<any>()).toMatchObject({
        token_endpoint_auth_method: 'client_secret_basic',
        client_secret: expect.any(String),
      });

      // Nothing said: the RFC 7591 default, a confidential client.
      const defaults = await register({});
      expect(defaults.status).toBe(201);
      expect((await defaults.json<any>()).token_endpoint_auth_method).toBe('client_secret_basic');

      // DCR only: administrative code can still create a public client.
      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const admin = await mockEnv.OAUTH_PROVIDER!.createClient({
        redirectUris: ['https://client.example.com/callback'],
        tokenEndpointAuthMethod: 'none',
      });
      expect(admin.tokenEndpointAuthMethod).toBe('none');
    });

    it('should register a new client', async () => {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);

      const registeredClient = await response.json<any>();
      expect(registeredClient.client_id).toBeDefined();
      expect(registeredClient.client_secret).toBeDefined();
      expect(registeredClient.client_secret_expires_at).toBeGreaterThan(0);
      expect(registeredClient.client_secret_issued_at).toEqual(expect.any(Number));
      expect(registeredClient.redirect_uris).toEqual(['https://client.example.com/callback']);
      expect(registeredClient.client_name).toBe('Test Client');
      // Verify the client was saved to KV
      const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
      expect(savedClient).not.toBeNull();
      expect(savedClient.clientId).toBe(registeredClient.client_id);
      // Secret should be stored as a hash
      expect(savedClient.clientSecret).not.toBe(registeredClient.client_secret);
      expect(savedClient.authMethodExplicit).toBe(true);
      expect(registeredClient.authMethodExplicit).toBeUndefined();
    });

    it('should register a public client', async () => {
      const clientData = {
        redirect_uris: ['https://spa.example.com/callback'],
        client_name: 'SPA Client',
        token_endpoint_auth_method: 'none',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);

      const registeredClient = await response.json<any>();
      expect(registeredClient.client_id).toBeDefined();
      expect(registeredClient.client_secret).toBeUndefined(); // Public client should not have a secret
      expect(registeredClient.client_secret_expires_at).toBeUndefined();
      expect(registeredClient.client_secret_issued_at).toBeUndefined();
      expect(registeredClient.token_endpoint_auth_method).toBe('none');

      // Verify the client was saved to KV
      const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
      expect(savedClient).not.toBeNull();
      expect(savedClient.clientSecret).toBeUndefined(); // No secret stored
      expect(savedClient.authMethodExplicit).toBe(true);
    });

    it('should apply RFC 7591 defaults and return the values actually registered', async () => {
      const response = await registerMetadata();

      expect(response.status).toBe(201);
      const registeredClient = await response.json<any>();
      expect(registeredClient.token_endpoint_auth_method).toBe('client_secret_basic');
      expect(registeredClient.grant_types).toEqual(['authorization_code']);
      expect(registeredClient.response_types).toEqual(['code']);

      const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
      expect(savedClient.grantTypes).toEqual(['authorization_code']);
      expect(savedClient.responseTypes).toEqual(['code']);
      expect(savedClient.authMethodExplicit).toBeUndefined();
      expect(registeredClient.authMethodExplicit).toBeUndefined();
    });

    it('should negotiate token authentication from client metadata choices', async () => {
      const response = await registerMetadata({
        token_endpoint_auth_method: 'private_key_jwt',
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
      });

      expect(response.status).toBe(201);
      const client = await response.json<any>();
      expect(client.token_endpoint_auth_method).toBe('none');
      expect(client.token_endpoint_auth_methods_supported).toBeUndefined();
      expect(client.client_secret).toBeUndefined();
    });

    it('should accept enabled extension grant and response types', async () => {
      const response = await registerMetadata({
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        response_types: ['code'],
      });

      expect(response.status).toBe(201);
      const client = await response.json<any>();
      expect(client.grant_types).toEqual([
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ]);
      expect(client.response_types).toEqual(['code']);
    });

    it('registers the supported subset when a client declares extra grant types', async () => {
      const response = await registerMetadata({
        token_endpoint_auth_method: 'none',
        redirect_uris: ['http://127.0.0.1:33418/', 'https://vscode.dev/redirect'],
        grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code'],
        response_types: ['code'],
      });

      expect(response.status).toBe(201);
      const client = await response.json<any>();
      expect(client.grant_types).toEqual(['authorization_code', 'refresh_token']);
      expect(client.response_types).toEqual(['code']);

      const savedClient = await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' });
      expect(savedClient.grantTypes).toEqual(['authorization_code', 'refresh_token']);
    });

    it('rejects a registration whose supported grant set is empty', async () => {
      const response = await registerMetadata({
        token_endpoint_auth_method: 'none',
        grant_types: ['urn:ietf:params:oauth:grant-type:device_code'],
        response_types: ['code'],
      });

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_client_metadata' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'client:' })).keys).toHaveLength(0);

      const emptyArrays = await registerMetadata({
        token_endpoint_auth_method: 'none',
        grant_types: [],
        response_types: [],
      });
      expect(emptyArrays.status).toBe(400);
      expect(await emptyArrays.json<any>()).toMatchObject({ error: 'invalid_client_metadata' });
    });

    it('still refuses a grant type that registration narrowed away', async () => {
      const register = await registerMetadata({
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'],
        response_types: ['code'],
      });
      expect(register.status).toBe(201);
      const client = await register.json<any>();

      const tokenResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          `grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=${encodeURIComponent(client.client_id)}`
        ),
        mockEnv,
        mockCtx
      );

      expect(tokenResponse.status).toBe(400);
      expect(await tokenResponse.json<any>()).toMatchObject({ error: 'unsupported_grant_type' });
    });

    it('still rejects malformed grant arrays', async () => {
      const response = await registerMetadata({ grant_types: 'authorization_code' });

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_client_metadata' });
    });

    it.each([
      ['unsupported authentication method', { token_endpoint_auth_method: 'private_key_jwt' }],
      [
        'inconsistent authentication choices',
        { token_endpoint_auth_method: 'none', token_endpoint_auth_methods_supported: ['private_key_jwt'] },
      ],
      ['unsupported grant type', { grant_types: ['password'], response_types: [] }],
      ['unsupported response type', { grant_types: [], response_types: ['id_token'] }],
      ['code without authorization_code', { grant_types: ['refresh_token'], response_types: ['code'] }],
      ['authorization_code without code', { grant_types: ['authorization_code'], response_types: [] }],
    ])('should reject %s before storing the client', async (_label, metadata) => {
      const response = await registerMetadata(metadata);

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_client_metadata' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'client:' })).keys).toHaveLength(0);
    });

    it('should accept http(s) metadata URIs and persist them', async () => {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        client_uri: 'https://client.example.com',
        logo_uri: 'https://client.example.com/logo.png',
        policy_uri: 'http://client.example.com/privacy',
        tos_uri: 'https://client.example.com/terms',
        jwks_uri: 'https://client.example.com/.well-known/jwks.json',
        token_endpoint_auth_method: 'none',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);

      const registeredClient = await response.json<any>();
      expect(registeredClient.client_uri).toBe('https://client.example.com');
      expect(registeredClient.logo_uri).toBe('https://client.example.com/logo.png');
      expect(registeredClient.policy_uri).toBe('http://client.example.com/privacy');
      expect(registeredClient.tos_uri).toBe('https://client.example.com/terms');
      expect(registeredClient.jwks_uri).toBe('https://client.example.com/.well-known/jwks.json');
    });

    describe('should reject metadata URIs with unsafe schemes', () => {
      const uriFields = ['client_uri', 'logo_uri', 'policy_uri', 'tos_uri', 'jwks_uri'];
      const unsafeUris = [
        'javascript:alert(1)',
        'javascript:1/*poc*/',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:msgbox(1)',
        'file:///etc/passwd',
        'not-a-url',
        '/relative/path',
      ];

      uriFields.forEach((field) => {
        unsafeUris.forEach((unsafeUri) => {
          it(`rejects ${field} = ${unsafeUri}`, async () => {
            const clientData: Record<string, unknown> = {
              redirect_uris: ['https://client.example.com/callback'],
              client_name: 'Test Client',
              token_endpoint_auth_method: 'none',
              [field]: unsafeUri,
            };

            const request = createMockRequest(
              'https://example.com/oauth/register',
              'POST',
              { 'Content-Type': 'application/json' },
              JSON.stringify(clientData)
            );

            const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

            expect(response.status).toBe(400);
            const body = await response.json<any>();
            expect(body.error).toBe('invalid_client_metadata');
          });
        });
      });
    });

    describe('RFC 7591 §2.2 internationalized metadata variants', () => {
      it('persists localized variants and echoes them in the response', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          'client_name#ja': 'テストクライアント',
          'client_name#fr': 'Client de test',
          client_uri: 'https://client.example.com',
          'client_uri#ja': 'https://client.example.com/ja',
          'tos_uri#fr': 'https://client.example.com/fr/terms',
          'policy_uri#de': 'https://client.example.com/de/privacy',
          'logo_uri#ja': 'https://client.example.com/ja/logo.png',
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        expect(response.status).toBe(201);

        const registeredClient = await response.json<any>();
        // Canonical values still present
        expect(registeredClient.client_name).toBe('Test Client');
        expect(registeredClient.client_uri).toBe('https://client.example.com');
        // Localized variants echoed back as top-level `field#tag` members
        expect(registeredClient['client_name#ja']).toBe('テストクライアント');
        expect(registeredClient['client_name#fr']).toBe('Client de test');
        expect(registeredClient['client_uri#ja']).toBe('https://client.example.com/ja');
        expect(registeredClient['tos_uri#fr']).toBe('https://client.example.com/fr/terms');
        expect(registeredClient['policy_uri#de']).toBe('https://client.example.com/de/privacy');
        expect(registeredClient['logo_uri#ja']).toBe('https://client.example.com/ja/logo.png');

        // Stored under the flat `i18n` map keyed by raw `field#tag`
        const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
        expect(savedClient.i18n).toEqual({
          'client_name#ja': 'テストクライアント',
          'client_name#fr': 'Client de test',
          'client_uri#ja': 'https://client.example.com/ja',
          'tos_uri#fr': 'https://client.example.com/fr/terms',
          'policy_uri#de': 'https://client.example.com/de/privacy',
          'logo_uri#ja': 'https://client.example.com/ja/logo.png',
        });
      });

      it('preserves case of BCP 47 language tags', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          'client_name#ja-Jpan-JP': 'テスト',
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        expect(response.status).toBe(201);
        const registeredClient = await response.json<any>();
        expect(registeredClient['client_name#ja-Jpan-JP']).toBe('テスト');
      });

      it('omits the i18n map when no localized variants are present', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        const registeredClient = await response.json<any>();
        const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
        expect(savedClient.i18n).toBeUndefined();
      });

      it('only captures the RFC §2.2 human-readable fields, ignoring others', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          'client_name#ja': 'テスト',
          // Not a §2.2 human-readable field — must be ignored, not stored
          'jwks_uri#ja': 'https://client.example.com/ja/jwks.json',
          'contacts#ja': 'ignored',
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        expect(response.status).toBe(201);
        const registeredClient = await response.json<any>();
        const savedClient = await mockEnv.OAUTH_KV.get(`client:${registeredClient.client_id}`, { type: 'json' });
        expect(savedClient.i18n).toEqual({ 'client_name#ja': 'テスト' });
        expect(registeredClient['jwks_uri#ja']).toBeUndefined();
        expect(registeredClient['contacts#ja']).toBeUndefined();
      });

      it('applies http(s) scheme validation to localized URI variants', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          'tos_uri#fr': 'javascript:alert(1)',
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        expect(response.status).toBe(400);
        const body = await response.json<any>();
        expect(body.error).toBe('invalid_client_metadata');
      });

      it('rejects non-string localized variant values', async () => {
        const clientData = {
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Test Client',
          'client_name#ja': 123,
          token_endpoint_auth_method: 'none',
        };

        const request = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
        expect(response.status).toBe(400);
        const body = await response.json<any>();
        expect(body.error).toBe('invalid_client_metadata');
      });
    });
  });

  describe('Client Registration Callback', () => {
    it('should invoke callback and allow registration when callback returns void', async () => {
      const callback = vi.fn();
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: callback,
      });

      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Callback Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);
      expect(callback).toHaveBeenCalledOnce();
      expect(callback).toHaveBeenCalledWith(
        expect.objectContaining({
          clientMetadata: expect.objectContaining({
            client_name: 'Callback Test Client',
            redirect_uris: ['https://client.example.com/callback'],
          }),
          request: expect.any(Request),
        })
      );
    });

    it('should reject registration with RFC 7591 §3.2.2 defaults when callback returns an object', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: () => ({
          description: 'Registration requires approval',
        }),
      });

      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Rejected Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await provider.fetch(request, mockEnv, mockCtx);

      // Defaults follow RFC 7591 §3.2.2: `invalid_client_metadata` / 400
      expect(response.status).toBe(400);
      const body = await response.json<any>();
      expect(body.error).toBe('invalid_client_metadata');
      expect(body.error_description).toBe('Registration requires approval');

      // Verify no client was stored
      const keys = await mockEnv.OAUTH_KV.list({ prefix: 'client:' });
      expect(keys.keys.length).toBe(0);
    });

    it('should reject with custom error code when callback provides one', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: () => ({
          code: 'invalid_client_metadata',
          description: 'client_name is required by policy',
          status: 400,
        }),
      });

      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(400);
      const body = await response.json<any>();
      expect(body.error).toBe('invalid_client_metadata');
      expect(body.error_description).toBe('client_name is required by policy');
    });

    it('should return 500 server_error when callback throws, keeping its message out of the response', async () => {
      const seen: unknown[] = [];
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: () => {
          throw new Error('upstream allowlist service unavailable');
        },
        onError: ({ internal }) => {
          seen.push(internal.detail);
        },
      });

      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(500);
      const body = await response.json<any>();
      expect(body.error).toBe('server_error');
      // The message may be internal: the client gets a fixed description, onError gets the error.
      expect(body.error_description).toBe('Client registration callback failed');
      expect((seen[0] as Error).message).toBe('upstream allowlist service unavailable');

      // No client should have been stored
      const keys = await mockEnv.OAUTH_KV.list({ prefix: 'client:' });
      expect(keys.keys.length).toBe(0);
    });

    it('refuses a registration body over 1 MiB even without a Content-Length', async () => {
      // A chunked body carries no Content-Length, so the declared-size check alone can't see it.
      // Offer 10 MiB in 512 KiB chunks and count how many are pulled: reading must stop at the limit.
      const chunk = new TextEncoder().encode(' '.repeat(512 * 1024));
      let pulled = 0;
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pulled === 20) return controller.close();
          pulled++;
          controller.enqueue(chunk);
        },
        cancel() {
          cancelled = true;
        },
      });
      const request = new Request('https://example.com/oauth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        duplex: 'half',
      } as RequestInit);
      expect(request.headers.get('Content-Length')).toBeNull();

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      expect(response.status).toBe(413);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_request' });
      // Three chunks pass the limit; the clone kept for the callback reads a little ahead. All 20 before.
      expect(pulled).toBeLessThanOrEqual(6);
      // And the request stream itself is torn down, not left open behind the 413.
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(cancelled).toBe(true);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'client:' })).keys).toHaveLength(0);
    });

    it('should expose request body to the callback (cloned before parsing)', async () => {
      const seenBodies: string[] = [];
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: async ({ request }) => {
          // Body should be readable here even though the library has already parsed it
          seenBodies.push(await request.text());
        },
      });

      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Body Reader Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const rawBody = JSON.stringify(clientData);
      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        rawBody
      );

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);
      expect(seenBodies).toEqual([rawBody]);
    });

    it('should support async callback', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationCallback: async ({ request }) => {
          // Simulate async validation (e.g. checking an initial access token).
          // IAT failure is an auth problem, not a metadata problem, so we
          // override the RFC 7591 §3.2.2 defaults to return 401/invalid_token.
          const authHeader = request.headers.get('Authorization');
          if (!authHeader || authHeader !== 'Bearer valid-initial-token') {
            return {
              code: 'invalid_token',
              status: 401,
              description: 'Valid initial access token required',
            };
          }
        },
      });

      // Without token — should be rejected
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const rejectedRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const rejectedResponse = await provider.fetch(rejectedRequest, mockEnv, mockCtx);
      expect(rejectedResponse.status).toBe(401);
      const rejectedBody = await rejectedResponse.json<any>();
      expect(rejectedBody.error).toBe('invalid_token');

      // With valid token — should succeed
      const approvedRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json', Authorization: 'Bearer valid-initial-token' },
        JSON.stringify(clientData)
      );

      const approvedResponse = await provider.fetch(approvedRequest, mockEnv, mockCtx);
      expect(approvedResponse.status).toBe(201);
    });
  });

  describe('Authorization Code Flow', () => {
    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    // Helper to create a test client before authorization tests
    async function createTestClient() {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      clientId = client.client_id;
      clientSecret = client.client_secret;
      redirectUri = 'https://client.example.com/callback';
    }

    beforeEach(async () => {
      await createTestClient();
    });

    it('should handle the authorization request and redirect', async () => {
      // Create an authorization request
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      // The default handler will process this request and generate a redirect
      const response = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);

      expect(response.status).toBe(302);

      // Check that we're redirected to the client's redirect_uri with a code
      const location = response.headers.get('Location');
      expect(location).toBeDefined();
      expect(location).toContain(redirectUri);
      expect(location).toContain('code=');
      expect(location).toContain('state=xyz123');

      // Extract the authorization code from the redirect URL
      const url = new URL(location!);
      const code = url.searchParams.get('code');
      expect(code).toBeDefined();
      expect(url.searchParams.get('iss')).toBe('https://example.com');

      // Verify a grant was created in KV
      const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grants.keys.length).toBe(1);
    });

    it.each([
      ['missing response_type', '', 'invalid_request'],
      ['unsupported response_type', '&response_type=unsupported', 'unsupported_response_type'],
    ])('tags redirectable %s with validated response context', async (_label, responseType, code) => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=state-123${responseType}`
      );

      const error = (await oauthProvider
        .fetch(authRequest, mockEnv, mockCtx)
        .catch((thrown) => thrown)) as AuthorizationError;
      expect(error).toMatchObject({
        name: 'AuthorizationError',
        code,
        redirectUri,
        state: 'state-123',
        issuer: 'https://example.com',
      });
      // A ready error redirect back to the client: error, description, state and iss.
      const redirect = new URL(error.redirectTo!);
      expect(redirect.origin + redirect.pathname).toBe(redirectUri);
      expect(Object.fromEntries(redirect.searchParams)).toEqual({
        error: code,
        error_description: error.description,
        state: 'state-123',
        iss: 'https://example.com',
      });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('builds the error redirect for a validated request, omitting what the client did not send', () => {
      const full = new URL(
        authorizationErrorRedirect(
          { redirectUri: 'https://client.example/cb?keep=1', state: 's', issuer: 'https://example.com' },
          'access_denied',
          'The user declined'
        )
      );
      expect(full.searchParams.get('keep')).toBe('1');
      expect(Object.fromEntries(full.searchParams)).toEqual({
        keep: '1',
        error: 'access_denied',
        error_description: 'The user declined',
        state: 's',
        iss: 'https://example.com',
      });
      const minimal = new URL(
        authorizationErrorRedirect({ redirectUri: 'https://client.example/cb' }, 'access_denied')
      );
      expect(Object.fromEntries(minimal.searchParams)).toEqual({ error: 'access_denied' });
    });

    it('drops stale error parameters and stays local for an unparseable URI', () => {
      // A registered redirect URI's own query can't stand in for the error response's parameters.
      const stale = new URL(
        authorizationErrorRedirect(
          { redirectUri: 'https://client.example/cb?keep=1&state=old&iss=https://evil&error_description=old' },
          'access_denied'
        )
      );
      expect(Object.fromEntries(stale.searchParams)).toEqual({ keep: '1', error: 'access_denied' });

      // A registered URI that can't be parsed leaves no redirect instead of throwing: render locally.
      const error = new AuthorizationError('invalid_request', { description: 'x', redirectUri: 'http://[bad' });
      expect(error.redirectTo).toBeUndefined();
    });

    it('refuses an implicit-flow request with unsupported_response_type, in the query', async () => {
      // OAuth 2.1 dropped the implicit grant: response_type=token is refused once the redirect URI is
      // known good, so the client hears about it the ordinary way.
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=token&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read&state=state-imp`
      );
      const error = (await oauthProvider
        .fetch(authRequest, mockEnv, mockCtx)
        .catch((thrown) => thrown)) as AuthorizationError;
      expect(error).toBeInstanceOf(AuthorizationError);
      expect(error.code).toBe('unsupported_response_type');
      const redirect = new URL(error.redirectTo!);
      expect(redirect.hash).toBe('');
      expect(Object.fromEntries(redirect.searchParams)).toMatchObject({
        error: 'unsupported_response_type',
        state: 'state-imp',
        iss: 'https://example.com',
      });
    });

    it('keeps unknown clients and invalid redirects local', async () => {
      const unknownClient = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=unknown` +
          `&redirect_uri=${encodeURIComponent('https://attacker.example/callback')}&state=secret`
      );
      const badRedirect = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent('https://attacker.example/callback')}&state=secret`
      );

      for (const request of [unknownClient, badRedirect]) {
        try {
          await oauthProvider.fetch(request, mockEnv, mockCtx);
          throw new Error('Expected AuthorizationError');
        } catch (error) {
          expect(error).toBeInstanceOf(AuthorizationError);
          expect(error).toMatchObject({ name: 'AuthorizationError', code: 'invalid_request' });
          expect((error as AuthorizationError).redirectUri).toBeUndefined();
          expect((error as AuthorizationError).redirectTo).toBeUndefined();
          expect((error as AuthorizationError).state).toBeUndefined();
        }
      }
    });

    it('should prioritize a missing response_type over later PKCE validation', async () => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&state=state-123`
      );

      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toMatchObject({
        code: 'invalid_request',
      });
    });

    it('should reject a response type excluded by registered client metadata', async () => {
      const registrationResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: [redirectUri],
            client_name: 'Token Exchange Only Client',
            token_endpoint_auth_method: 'none',
            grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
            response_types: [],
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registrationResponse.json<any>();
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&state=state-123` +
          `&code_challenge=test-challenge&code_challenge_method=plain`
      );

      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toMatchObject({
        code: 'unauthorized_client',
      });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('should keep unsupported response errors local when the redirect URI is invalid', async () => {
      const invalidRedirectUri = 'https://attacker.example.com/callback';
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=unsupported&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(invalidRedirectUri)}&state=state-123`
      );

      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('should reject authorization request with invalid redirect URI', async () => {
      // Create an authorization request with an invalid redirect URI
      const invalidRedirectUri = 'https://attacker.example.com/callback';
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(invalidRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      // Expect the request to be rejected
      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

      // Verify no grant was created
      const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grants.keys.length).toBe(0);
    });

    it('should reject authorization request with invalid client id', async () => {
      // Create an authorization request with an invalid redirect URI
      const invalidClientId = 'attackerClientId';
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${invalidClientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      // Expect the request to be rejected
      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid client');

      // Verify no grant was created
      const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grants.keys.length).toBe(0);
    });

    it('should reject authorization request with invalid client id and redirect uri', async () => {
      // Create an authorization request with an invalid redirect URI
      const invalidRedirectUri = 'https://attacker.example.com/callback';
      const invalidClientId = 'attackerClientId';
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${invalidClientId}` +
          `&redirect_uri=${encodeURIComponent(invalidRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      // Expect the request to be rejected
      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid client');

      // Verify no grant was created
      const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grants.keys.length).toBe(0);
    });

    it('should reject authorization request with javascript: redirect URI', async () => {
      // Create an authorization request with a javascript: redirect URI
      const javascriptRedirectUri = 'javascript:alert("xss")';
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(javascriptRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      // Expect the request to be rejected
      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

      // Verify no grant was created
      const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grants.keys.length).toBe(0);
    });

    it('should reject unsupported response types in completeAuthorization before storage', async () => {
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const helpers = mockEnv.OAUTH_PROVIDER!;
      const authRequest = await helpers.parseAuthRequest(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read&state=state-123`
        )
      );

      await helpers.completeAuthorization({
        request: authRequest,
        userId: 'test-user-123',
        metadata: {},
        scope: ['read'],
        props: {},
      });
      const originalGrantKeys = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys.map((key) => key.name);

      await expect(
        helpers.completeAuthorization({
          request: { ...authRequest, responseType: 'unsupported' },
          userId: 'test-user-123',
          metadata: {},
          scope: ['read'],
          props: {},
        })
      ).rejects.toMatchObject({ code: 'unsupported_response_type' });

      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys.map((key) => key.name)).toEqual(
        originalGrantKeys
      );
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it.each([
      ['missing PKCE', {}, 'Public clients must use PKCE'],
      [
        'an unsupported PKCE method',
        { codeChallenge: 'attacker-controlled-plain-verifier', codeChallengeMethod: 'S512' },
        'Unsupported PKCE code_challenge_method',
      ],
    ])('should reject %s in reconstructed completeAuthorization requests', async (_label, pkce, error) => {
      const registration = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: [redirectUri],
            client_name: 'Public PKCE Client',
            token_endpoint_auth_method: 'none',
          })
        ),
        mockEnv,
        mockCtx
      );
      const publicClient = await registration.json<any>();
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);

      await expect(
        mockEnv.OAUTH_PROVIDER!.completeAuthorization({
          request: {
            responseType: 'code',
            clientId: publicClient.client_id,
            redirectUri,
            scope: ['read'],
            state: 'reconstructed-pkce-request',
            issuer: 'https://example.com',
            ...pkce,
          },
          userId: 'test-user-123',
          metadata: {},
          scope: ['read'],
          props: {},
        })
      ).rejects.toThrow(error);

      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('should reject completeAuthorization if redirect_uri is invalid', async () => {
      // This test ensures that completeAuthorization re-validates the redirect_uri.
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=xyz123`
      );

      // Manually trigger the fetch to populate env.OAUTH_PROVIDER
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const helpers = mockEnv.OAUTH_PROVIDER!;

      // Parse the request to get a valid AuthRequest object
      const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

      // Manually tamper with the redirect_uri after parsing
      const tamperedRequest = { ...oauthReqInfo, redirectUri: 'https://attacker.com' };

      // Expect completeAuthorization to throw because the redirect_uri is not registered
      await expect(
        helpers.completeAuthorization({
          request: tamperedRequest,
          userId: 'test-user-123',
          metadata: {},
          scope: tamperedRequest.scope,
          props: {},
        })
      ).rejects.toThrow('Invalid redirect URI');
    });
  });

  describe('Public clients and PKCE', () => {
    let clientId: string;
    let redirectUri: string;

    // Helper to create a test client before authorization tests
    async function createPublicClient() {
      const clientData = {
        redirect_uris: ['https://spa-client.example.com/callback'],
        client_name: 'SPA Test Client',
        token_endpoint_auth_method: 'none', // Public client
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      clientId = client.client_id;
      redirectUri = 'https://spa-client.example.com/callback';
    }

    beforeEach(async () => {
      await createPublicClient();
    });

    it('should reject authorization code requests from public clients without PKCE', async () => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow(
        'Public clients must use PKCE with the authorization code flow.'
      );

      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('rejects the removed allowImplicitFlow at construction and refuses response_type=token', async () => {
      const options = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
      };
      // JavaScript callers get a clear error instead of implicit clients silently breaking.
      expect(() => new OAuthProvider({ ...options, allowImplicitFlow: true } as typeof options)).toThrow(
        'allowImplicitFlow has been removed: OAuth 2.1 and MCP use the authorization code flow with PKCE.'
      );
      const provider = new OAuthProvider({ ...options, allowImplicitFlow: false } as typeof options);

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=token&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      await expect(provider.fetch(authRequest, mockEnv, mockCtx)).rejects.toMatchObject({
        code: 'unsupported_response_type',
      });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it.each([
      ['an explicit plain method', '&code_challenge_method=plain'],
      ['an omitted method', ''],
    ])('should reject plain PKCE with %s by default', async (_label, method) => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123` +
          `&code_challenge=test_challenge${method}`
      );

      await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow(
        'The plain PKCE method is not allowed. Use S256 instead.'
      );
    });

    it('refuses a code issued with a plain challenge before the upgrade', async () => {
      const authResponse = await oauthProvider.fetch(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read&state=xyz123` +
            `&code_challenge=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&code_challenge_method=S256`
        ),
        mockEnv,
        mockCtx
      );
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;
      // What an older version with allowPlainPKCE stored: the verifier itself, method plain.
      const verifier = 'legacy-plain-code-verifier-that-is-at-least-43-characters';
      const [grantKey] = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys.map((key) => key.name);
      const grant = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as Record<string, unknown>;
      await mockEnv.OAUTH_KV.put(
        grantKey,
        JSON.stringify({ ...grant, codeChallenge: verifier, codeChallengeMethod: 'plain' })
      );

      const tokenResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: redirectUri,
            client_id: clientId,
            code_verifier: verifier,
          }).toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(400);
      expect(await tokenResponse.json<any>()).toMatchObject({
        error: 'invalid_grant',
        error_description: 'The plain PKCE method is not allowed. Use S256 instead.',
      });
    });

    it('should accept S256 PKCE by default', async () => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123` +
          `&code_challenge=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&code_challenge_method=S256`
      );

      expect((await oauthProvider.fetch(authRequest, mockEnv, mockCtx)).status).toBe(302);
    });
  });

  describe('Redirect URI Scheme Validation (Security)', () => {
    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    // Helper to create a test client before authorization tests
    async function createTestClient() {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      clientId = client.client_id;
      clientSecret = client.client_secret;
      redirectUri = 'https://client.example.com/callback';
    }

    beforeEach(async () => {
      await createTestClient();
    });

    describe('should reject dangerous pseudo-schemes (case-sensitive baseline)', () => {
      const dangerousSchemes = [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:msgbox(1)',
        'file:///etc/passwd',
        'mailto:attacker@evil.com',
        'blob:https://example.com/uuid',
      ];

      dangerousSchemes.forEach((maliciousUri) => {
        it(`should reject ${maliciousUri.split(':')[0]}: scheme`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(maliciousUri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should block mixed-case scheme bypass attempts', () => {
      const mixedCaseSchemes = [
        'JaVaScRiPt:alert(1)',
        'JAVASCRIPT:alert(1)',
        'JavaScript:alert(1)',
        'DaTa:text/html,<script>alert(1)</script>',
        'DATA:text/html,<script>alert(1)</script>',
        'VbScRiPt:msgbox(1)',
        'VBSCRIPT:msgbox(1)',
        'FiLe:///etc/passwd',
        'FILE:///etc/passwd',
        'MaIlTo:attacker@evil.com',
        'MAILTO:attacker@evil.com',
        'BlOb:https://example.com/uuid',
        'BLOB:https://example.com/uuid',
      ];

      mixedCaseSchemes.forEach((maliciousUri) => {
        it(`should reject ${maliciousUri}`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(maliciousUri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should block leading whitespace/control character bypass attempts', () => {
      const bypassAttempts = [
        { desc: 'leading space', uri: ' javascript:alert(1)' },
        { desc: 'leading tab', uri: '\tjavascript:alert(1)' },
        { desc: 'leading newline', uri: '\njavascript:alert(1)' },
        { desc: 'leading carriage return', uri: '\rjavascript:alert(1)' },
        { desc: 'leading null byte', uri: '\x00javascript:alert(1)' },
        { desc: 'multiple leading spaces', uri: '   javascript:alert(1)' },
        { desc: 'leading vertical tab', uri: '\x0Bjavascript:alert(1)' },
        { desc: 'leading form feed', uri: '\x0Cjavascript:alert(1)' },
        { desc: 'trailing space with javascript', uri: ' javascript:alert(1) ' },
      ];

      bypassAttempts.forEach(({ desc, uri }) => {
        it(`should reject URI with ${desc}`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(uri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should block embedded control character bypass attempts', () => {
      const bypassAttempts = [
        { desc: 'tab in scheme name', uri: 'jav\tascript:alert(1)' },
        { desc: 'newline in scheme name', uri: 'java\nscript:alert(1)' },
        { desc: 'null byte in scheme name', uri: 'java\x00script:alert(1)' },
        { desc: 'carriage return in scheme', uri: 'java\rscript:alert(1)' },
        { desc: 'vertical tab in scheme', uri: 'java\x0Bscript:alert(1)' },
        { desc: 'form feed in scheme', uri: 'java\x0Cscript:alert(1)' },
        { desc: 'multiple control chars', uri: 'ja\x00va\tsc\nript:alert(1)' },
      ];

      bypassAttempts.forEach(({ desc, uri }) => {
        it(`should reject URI with ${desc}`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(uri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should block control characters in legitimate URIs', () => {
      const controlCharVariants = [
        { desc: 'DELETE char (0x7F) in path', uri: 'https://example.com\x7F/callback' },
        { desc: 'null byte in path', uri: 'https://example.com/call\x00back' },
        { desc: 'tab in path', uri: 'https://example.com/call\tback' },
        { desc: 'newline after scheme', uri: 'https:\n//example.com/callback' },
        { desc: 'C1 control (0x80) in host', uri: 'https://exam\x80ple.com/callback' },
        { desc: 'C1 control (0x9F) in path', uri: 'https://example.com/call\x9Fback' },
        { desc: 'boundary C0 (0x1F)', uri: 'https://example.com/call\x1Fback' },
        { desc: 'boundary C1 (0x9F)', uri: 'https://example.com/call\x9Fback' },
        { desc: 'control char in query', uri: 'https://example.com/callback?param=val\x00ue' },
        { desc: 'control char in fragment', uri: 'https://example.com/callback#sec\x00tion' },
      ];

      controlCharVariants.forEach(({ desc, uri }) => {
        it(`should reject URI with ${desc}`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(uri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should block data: URI variations', () => {
      const dataUriVariants = [
        'data:text/html,<script>alert(1)</script>',
        'DaTa:text/html,<script>alert(1)</script>',
        ' data:text/html,<script>alert(1)</script>',
        'da\tta:text/html,<script>alert(1)</script>',
        'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
      ];

      dataUriVariants.forEach((uri) => {
        it(`should reject ${uri.substring(0, 30)}...`, async () => {
          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${clientId}` +
              `&redirect_uri=${encodeURIComponent(uri)}` +
              `&scope=read&state=xyz123`
          );

          await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow('Invalid redirect URI');

          // Verify no grant was created
          const grants = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
          expect(grants.keys.length).toBe(0);
        });
      });
    });

    describe('should allow legitimate URIs', () => {
      const legitimateUris = [
        'https://client.example.com/callback',
        'https://client.example.com/callback?param=value',
        'https://client.example.com:8080/callback',
        'http://localhost:3000/callback',
        'http://127.0.0.1:8080/callback',
        'http://[::1]:8080/callback',
      ];

      legitimateUris.forEach((uri) => {
        it(`should allow ${uri}`, async () => {
          // First, we need to register a client with this URI
          const clientData = {
            redirect_uris: [uri],
            client_name: 'Test Client for ' + uri,
            token_endpoint_auth_method: 'client_secret_basic',
          };

          const registerRequest = createMockRequest(
            'https://example.com/oauth/register',
            'POST',
            { 'Content-Type': 'application/json' },
            JSON.stringify(clientData)
          );

          const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
          const client = await registerResponse.json<any>();

          const authRequest = createMockRequest(
            `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
              `&redirect_uri=${encodeURIComponent(uri)}` +
              `&scope=read&state=xyz123`
          );

          const response = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);

          // Should get a redirect, not an error
          expect(response.status).toBe(302);
          const location = response.headers.get('Location');
          expect(location).toBeDefined();
          expect(location).toContain('code=');
        });
      });
    });

    describe('should handle edge cases', () => {
      it('should reject empty redirect URI', async () => {
        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=&scope=read&state=xyz123`
        );

        await expect(oauthProvider.fetch(authRequest, mockEnv, mockCtx)).rejects.toThrow();
      });

      it('should reject relative URIs', async () => {
        // Relative URIs should be rejected at scheme validation
        const relativeUri = '/callback';

        const clientData = {
          redirect_uris: [relativeUri],
          client_name: 'Test Client with Relative URI',
          token_endpoint_auth_method: 'client_secret_basic',
        };

        const registerRequest = createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify(clientData)
        );

        // Should be rejected with "Invalid redirect URI" error
        const response = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
        expect(response.status).toBe(400);
        const errorBody = await response.json<any>();
        expect(errorBody.error).toBe('invalid_client_metadata');
        expect(errorBody.error_description).toBe('Invalid redirect URI');
      });
    });
  });

  describe('Authorization Code Flow Exchange', () => {
    type TokenEndpointAuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';
    type TestClientCredentials = {
      clientId: string;
      clientSecret?: string;
      tokenEndpointAuthMethod: TokenEndpointAuthMethod;
    };

    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    async function registerTestClient(
      tokenEndpointAuthMethod: TokenEndpointAuthMethod = 'client_secret_basic'
    ): Promise<TestClientCredentials> {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: tokenEndpointAuthMethod,
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      return {
        clientId: client.client_id,
        clientSecret: client.client_secret,
        tokenEndpointAuthMethod,
      };
    }

    async function seedV082Client(
      tokenEndpointAuthMethod: 'client_secret_basic' | 'client_secret_post',
      options?: { expirationTtl?: number }
    ): Promise<TestClientCredentials> {
      const clientId = `v0.8.2-${tokenEndpointAuthMethod}-${crypto.randomUUID()}`;
      const clientSecret = 'v0.8.2-client-secret';
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(clientSecret));
      const clientSecretHash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join(
        ''
      );

      // This intentionally mirrors the complete persisted client shape written by
      // v0.8.2: it has a registered method but predates explicit-method provenance.
      await mockEnv.OAUTH_KV.put(
        `client:${clientId}`,
        JSON.stringify({
          clientId,
          clientSecret: clientSecretHash,
          redirectUris: ['https://client.example.com/callback'],
          clientName: 'v0.8.2 Client',
          contacts: ['owner@example.com'],
          grantTypes: ['authorization_code', 'refresh_token'],
          responseTypes: ['code'],
          registrationDate: 1_754_000_000,
          tokenEndpointAuthMethod,
        }),
        options
      );

      return { clientId, clientSecret, tokenEndpointAuthMethod };
    }

    // Helper to create a test client before authorization tests
    async function createTestClient(tokenEndpointAuthMethod: TokenEndpointAuthMethod = 'client_secret_post') {
      const client = await registerTestClient(tokenEndpointAuthMethod);
      clientId = client.clientId;
      clientSecret = client.clientSecret!;
      redirectUri = 'https://client.example.com/callback';
    }

    async function requestRefreshTokenWithAuthorization(authorization: string): Promise<Response> {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', 'invalid-refresh-token');

      return oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: authorization,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function requestTokenWithClientAuthentication(
      client: TestClientCredentials,
      presentedMethod: TokenEndpointAuthMethod
    ): Promise<Response> {
      const params = new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'invalid-authorization-code',
      });
      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
      };
      const presentedSecret = client.clientSecret ?? 'unexpected-public-client-secret';

      if (presentedMethod === 'client_secret_basic') {
        headers.Authorization = `Basic ${btoa(`${client.clientId}:${presentedSecret}`)}`;
      }
      if (presentedMethod !== 'client_secret_basic') params.set('client_id', client.clientId);
      if (presentedMethod === 'client_secret_post') params.set('client_secret', presentedSecret);

      return oauthProvider.fetch(
        createMockRequest('https://example.com/oauth/token', 'POST', headers, params.toString()),
        mockEnv,
        mockCtx
      );
    }

    async function expectBasicClientError(response: Response, description: string): Promise<void> {
      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).toBe('Basic realm="OAuth"');
      expect(await response.json<any>()).toEqual({
        error: 'invalid_client',
        error_description: description,
      });
    }

    beforeEach(async () => {
      await createTestClient();
    });

    it.each([
      ['client_secret_basic', 'client_secret_basic', 400, 'invalid_grant'],
      ['client_secret_basic', 'client_secret_post', 401, 'invalid_client'],
      ['client_secret_basic', 'none', 401, 'invalid_client'],
      ['client_secret_post', 'client_secret_basic', 401, 'invalid_client'],
      ['client_secret_post', 'client_secret_post', 400, 'invalid_grant'],
      ['client_secret_post', 'none', 401, 'invalid_client'],
      ['none', 'client_secret_basic', 401, 'invalid_client'],
      ['none', 'client_secret_post', 401, 'invalid_client'],
      ['none', 'none', 400, 'invalid_grant'],
    ] as const)(
      'enforces registered token endpoint auth method %s when the client presents %s',
      async (registeredMethod, presentedMethod, expectedStatus, expectedError) => {
        const client = await registerTestClient(registeredMethod);
        const response = await requestTokenWithClientAuthentication(client, presentedMethod);
        const error = await response.json<any>();

        expect(response.status).toBe(expectedStatus);
        expect(error).toMatchObject({ error: expectedError });
        if (expectedError === 'invalid_client') {
          expect(error.error_description).toBe('Client authentication failed');
        }
        expect(response.headers.get('WWW-Authenticate')).toBe(
          presentedMethod === 'client_secret_basic' && expectedError === 'invalid_client' ? 'Basic realm="OAuth"' : null
        );
      }
    );

    // RFC 6749 §3.2: "Parameters sent without a value MUST be treated as if they were omitted."
    async function requestTokenWithForm(form: Record<string, string>, headers: Record<string, string> = {}) {
      return oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
          new URLSearchParams(form).toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    it.each([
      ['an empty client_secret', { client_secret: '' }],
      ['empty client assertion parameters', { client_assertion: '', client_assertion_type: '' }],
    ])('treats %s from a public client as omitted', async (_label, extra) => {
      const client = await registerTestClient('none');
      const response = await requestTokenWithForm({
        grant_type: 'authorization_code',
        code: 'invalid-authorization-code',
        client_id: client.clientId,
        ...extra,
      });

      // Client authentication passed as `none`; only the bogus code fails.
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('still refuses a public client that sends a non-empty client_secret', async () => {
      const client = await registerTestClient('none');
      const response = await requestTokenWithForm({
        grant_type: 'authorization_code',
        code: 'invalid-authorization-code',
        client_id: client.clientId,
        client_secret: 'not-a-secret-it-was-issued',
      });

      expect(response.status).toBe(401);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_client' });
    });

    it('refuses a confidential client whose client_secret is empty, as if it sent none', async () => {
      const client = await registerTestClient('client_secret_post');
      const response = await requestTokenWithForm({
        grant_type: 'authorization_code',
        code: 'invalid-authorization-code',
        client_id: client.clientId,
        client_secret: '',
      });

      expect(response.status).toBe(401);
      expect(await response.json<any>()).toEqual({
        error: 'invalid_client',
        error_description: 'Client authentication failed',
      });
    });

    it.each(['client_id', 'client_secret'])(
      'does not count an empty %s form parameter as a second method next to Basic',
      async (parameter) => {
        const client = await registerTestClient('client_secret_basic');
        const response = await requestTokenWithForm(
          { grant_type: 'authorization_code', code: 'invalid-authorization-code', [parameter]: '' },
          { Authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}` }
        );

        expect(response.status).toBe(400);
        expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
      }
    );

    it('authenticates a public client revocation that sends an empty client_secret', async () => {
      const client = await registerTestClient('none');
      const response = await requestTokenWithForm({
        token: 'unknown-token',
        client_id: client.clientId,
        client_secret: '',
      });

      expect(response.status).toBe(200);
    });

    it.each([
      ['client_secret_basic', 'client_secret_post'],
      ['client_secret_post', 'client_secret_basic'],
    ] as const)(
      'accepts %s-to-%s transport interoperability for an exact v0.8.2 client record',
      async (registeredMethod, presentedMethod) => {
        const client = await seedV082Client(registeredMethod);
        const response = await requestTokenWithClientAuthentication(client, presentedMethod);

        expect(response.status).toBe(400);
        expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
      }
    );

    it('requires the same stored secret before accepting an unmarked client transport', async () => {
      const client = await seedV082Client('client_secret_post');
      const response = await requestTokenWithClientAuthentication(
        { ...client, clientSecret: 'not-the-registered-secret' },
        'client_secret_basic'
      );

      await expectBasicClientError(response, 'Client authentication failed: invalid client_secret');
    });

    it('lets a newly defaulted confidential registration use Basic or POST without exposing internal metadata', async () => {
      const registrationResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Defaulted Client',
          })
        ),
        mockEnv,
        mockCtx
      );
      const registration = await registrationResponse.json<any>();
      const client: TestClientCredentials = {
        clientId: registration.client_id,
        clientSecret: registration.client_secret,
        tokenEndpointAuthMethod: 'client_secret_basic',
      };

      expect(registration.authMethodExplicit).toBeUndefined();
      for (const presentedMethod of ['client_secret_basic', 'client_secret_post'] as const) {
        const response = await requestTokenWithClientAuthentication(client, presentedMethod);
        expect(response.status).toBe(400);
        expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
      }
    });

    it('does not rewrite or extend a legacy client record while authenticating it', async () => {
      const client = await seedV082Client('client_secret_basic', { expirationTtl: 60 });
      const put = vi.spyOn(mockEnv.OAUTH_KV, 'put');

      const response = await requestTokenWithClientAuthentication(client, 'client_secret_post');
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
      expect(put).not.toHaveBeenCalled();

      const storedBeforeExpiry = await mockEnv.OAUTH_KV.get(`client:${client.clientId}`, { type: 'json' });
      expect(storedBeforeExpiry.authMethodExplicit).toBeUndefined();
      mockEnv.OAUTH_KV.advanceTime(61_000);
      expect(await mockEnv.OAUTH_KV.get(`client:${client.clientId}`, { type: 'json' })).toBeNull();
    });

    it.each([
      ['client_secret_basic', 'client_secret_post'],
      ['client_secret_post', 'client_secret_basic'],
    ] as const)(
      'uses %s-to-%s compatibility for revocation while constraining explicit clients',
      async (registeredMethod, presentedMethod) => {
        const revoke = (client: TestClientCredentials): Promise<Response> => {
          const body = new URLSearchParams({ token: 'already-unknown-token' });
          const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
          if (presentedMethod === 'client_secret_basic') {
            headers.Authorization = `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}`;
          } else {
            body.set('client_id', client.clientId);
            body.set('client_secret', client.clientSecret!);
          }
          return oauthProvider.fetch(
            createMockRequest('https://example.com/oauth/token', 'POST', headers, body.toString()),
            mockEnv,
            mockCtx
          );
        };

        const legacyResponse = await revoke(await seedV082Client(registeredMethod));
        expect(legacyResponse.status).toBe(200);

        const explicitResponse = await revoke(await registerTestClient(registeredMethod));
        expect(explicitResponse.status).toBe(401);
        expect(explicitResponse.headers.get('WWW-Authenticate')).toBe(
          presentedMethod === 'client_secret_basic' ? 'Basic realm="OAuth"' : null
        );
        expect(await explicitResponse.json<any>()).toEqual({
          error: 'invalid_client',
          error_description: 'Client authentication failed',
        });
      }
    );

    it('does not broaden compatibility to public, malformed, unknown, or secretless records', async () => {
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('stored-secret'));
      const clientSecret = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      const cases = [
        { suffix: 'public', tokenEndpointAuthMethod: 'none', includeSecret: false },
        { suffix: 'missing-method', tokenEndpointAuthMethod: undefined, includeSecret: true },
        { suffix: 'unknown-method', tokenEndpointAuthMethod: 'private_key_jwt', includeSecret: true },
        { suffix: 'secretless', tokenEndpointAuthMethod: 'client_secret_basic', includeSecret: false },
        {
          suffix: 'invalid-explicit-marker',
          tokenEndpointAuthMethod: 'client_secret_basic',
          authMethodExplicit: false,
          includeSecret: true,
        },
      ];

      for (const testCase of cases) {
        const clientId = `legacy-${testCase.suffix}`;
        await mockEnv.OAUTH_KV.put(
          `client:${clientId}`,
          JSON.stringify({
            clientId,
            ...(testCase.includeSecret ? { clientSecret } : {}),
            redirectUris: ['https://client.example.com/callback'],
            ...(testCase.tokenEndpointAuthMethod === undefined
              ? {}
              : { tokenEndpointAuthMethod: testCase.tokenEndpointAuthMethod }),
            ...('authMethodExplicit' in testCase ? { authMethodExplicit: testCase.authMethodExplicit } : {}),
          })
        );
        const response = await requestTokenWithClientAuthentication(
          {
            clientId,
            clientSecret: 'stored-secret',
            tokenEndpointAuthMethod: 'client_secret_post',
          },
          'client_secret_post'
        );
        expect(response.status, testCase.suffix).toBe(401);
        expect(await response.json<any>()).toMatchObject({ error: 'invalid_client' });
      }

      const confidentialClient = await seedV082Client('client_secret_basic');
      const unauthenticatedResponse = await requestTokenWithClientAuthentication(confidentialClient, 'none');
      expect(unauthenticatedResponse.status).toBe(401);
      expect(await unauthenticatedResponse.json<any>()).toMatchObject({ error: 'invalid_client' });
    });

    it('treats a URL-shaped v0.8.2 KV client as stored metadata when CIMD is disabled', async () => {
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('stored-secret'));
      const clientSecret = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      const metadataUrlClientId = 'https://client.example.com/oauth/client.json';
      await mockEnv.OAUTH_KV.put(
        `client:${metadataUrlClientId}`,
        JSON.stringify({
          clientId: metadataUrlClientId,
          clientSecret,
          redirectUris: ['https://client.example.com/callback'],
          tokenEndpointAuthMethod: 'client_secret_basic',
        })
      );
      const metadataUrlResponse = await requestTokenWithClientAuthentication(
        {
          clientId: metadataUrlClientId,
          clientSecret: 'stored-secret',
          tokenEndpointAuthMethod: 'client_secret_post',
        },
        'client_secret_post'
      );
      expect(metadataUrlResponse.status).toBe(400);
      expect(await metadataUrlResponse.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('rejects missing secrets plus malformed and mixed Basic authentication for legacy records', async () => {
      const client = await seedV082Client('client_secret_post');
      const tokenBody = new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'invalid-code',
      });

      const missingSecretResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.clientId}:`)}`,
          },
          tokenBody.toString()
        ),
        mockEnv,
        mockCtx
      );
      await expectBasicClientError(missingSecretResponse, 'Client authentication failed: missing client_secret');

      const malformedResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: 'Basic definitely-not-base64',
          },
          tokenBody.toString()
        ),
        mockEnv,
        mockCtx
      );
      await expectBasicClientError(malformedResponse, 'Client authentication failed: invalid Basic credentials');

      tokenBody.set('client_id', client.clientId);
      tokenBody.set('client_secret', client.clientSecret!);
      const mixedResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}`,
          },
          tokenBody.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(mixedResponse.status).toBe(400);
      expect(await mixedResponse.json<any>()).toEqual({
        error: 'invalid_request',
        error_description: 'Client must not use multiple authentication methods',
      });
    });

    it('reports a stable internal mismatch reason while keeping the wire error generic', async () => {
      const onError = vi.fn();
      const provider = new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        onError,
      });
      const clientId = 'explicit-mismatch-client';
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('explicit-secret'));
      const clientSecret = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
      await mockEnv.OAUTH_KV.put(
        `client:${clientId}`,
        JSON.stringify({
          clientId,
          clientSecret,
          redirectUris: ['https://client.example.com/callback'],
          tokenEndpointAuthMethod: 'client_secret_basic',
          authMethodExplicit: true,
        })
      );

      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'authorization_code',
            code: 'invalid-code',
            client_id: clientId,
            client_secret: 'explicit-secret',
          }).toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(401);
      expect(await response.json<any>()).toEqual({
        error: 'invalid_client',
        error_description: 'Client authentication failed',
      });
      expect(onError).toHaveBeenCalledWith(
        expect.objectContaining({
          code: 'invalid_client',
          internal: {
            category: 'client-authentication',
            reason: 'token_endpoint_auth_method_mismatch',
            detail: {
              clientId,
              registeredMethod: 'client_secret_basic',
              presentedMethod: 'client_secret_post',
            },
          },
        })
      );
    });

    it('should exchange auth code for tokens', async () => {
      // First get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      // Now exchange the code for tokens
      // Use URLSearchParams which is proper for application/x-www-form-urlencoded
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      // Use the URLSearchParams object as the body - correctly encoded for Content-Type: application/x-www-form-urlencoded
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(200);

      const tokens = await tokenResponse.json<any>();
      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();
      expect(tokens.token_type).toBe('bearer');
      expect(tokens.expires_in).toBe(3600);

      // Verify token was stored in KV
      const tokenEntries = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokenEntries.keys.length).toBe(1);

      // Verify grant was updated (auth code removed, refresh token added)
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });

      expect(grant.authCodeId).toBeDefined(); // Auth code hash should be retained
      expect(grant.authCodeWrappedKey).toBeUndefined(); // Wrapped key removed marks code as used
      expect(grant.refreshTokenId).toBeDefined(); // Refresh token should be added
    });

    it('should fail closed when a stored grant has an unsupported PKCE method', async () => {
      const codeVerifier = generateRandomString(43);
      const hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
      const codeChallenge = base64UrlEncode(String.fromCharCode(...new Uint8Array(hashBuffer)));
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=legacy-pkce` +
          `&code_challenge=${codeChallenge}&code_challenge_method=S256`
      );
      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const grantKey = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      grant.codeChallenge = codeVerifier;
      grant.codeChallengeMethod = 'S512';
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grant));

      const params = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
        code_verifier: codeVerifier,
      });
      const rejected = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(rejected.status).toBe(400);
      expect(await rejected.json<any>()).toMatchObject({
        error: 'invalid_grant',
        error_description: expect.stringContaining('Unsupported PKCE code_challenge_method'),
      });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('should reject repeated token endpoint parameters', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('grant_type', 'authorization_code');
      params.append('refresh_token', 'invalid-refresh-token');
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Request parameter "grant_type" must not be repeated');
    });

    it('should reject a Content-Type header that merely contains the form media type without crashing', async () => {
      // Regression test for #239: a header like
      // "application/json, application/x-www-form-urlencoded" used to pass the loose
      // `includes()` check, then request.formData() threw and crashed the worker (500).
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/json, application/x-www-form-urlencoded' },
        JSON.stringify({ grant_type: 'authorization_code' })
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Content-Type must be application/x-www-form-urlencoded');
    });

    it('should accept a form Content-Type that includes parameters', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', 'invalid-refresh-token');
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      // The Content-Type check must pass (we get past it to an invalid_grant, not a
      // Content-Type rejection).
      const error = await tokenResponse.json<any>();
      expect(error.error_description).not.toBe('Content-Type must be application/x-www-form-urlencoded');
    });

    it.each([
      ['client_id', 'form-client-id'],
      ['client_secret', 'form-client-secret'],
    ])('should reject Basic auth combined with a present %s form parameter', async (parameter, value) => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', 'invalid-refresh-token');
      params.append(parameter, value);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Client must not use multiple authentication methods');
    });

    it('should reject malformed Base64 in Basic auth credentials', async () => {
      const response = await requestRefreshTokenWithAuthorization('Basic %');

      await expectBasicClientError(response, 'Client authentication failed: invalid Basic credentials');
    });

    it('should reject Basic auth credentials without a client ID separator', async () => {
      const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa(clientId)}`);

      await expectBasicClientError(response, 'Client authentication failed: invalid Basic credentials');
    });

    it('should reject malformed percent-encoding in Basic auth credentials', async () => {
      const malformedCredentials = [`%ZZ:${clientSecret}`, `${encodeURIComponent(clientId)}:%ZZ`];

      for (const credentials of malformedCredentials) {
        const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa(credentials)}`);

        await expectBasicClientError(response, 'Client authentication failed: invalid Basic credentials');
      }
    });

    it('should recognize the Basic auth scheme case-insensitively', async () => {
      await createTestClient('client_secret_basic');
      const response = await requestRefreshTokenWithAuthorization(`basic ${btoa(`${clientId}:${clientSecret}`)}`);

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toEqual({
        error: 'invalid_grant',
        error_description: 'Invalid token format',
      });
    });

    it('should challenge empty client IDs presented through Basic auth', async () => {
      const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa(`:${clientSecret}`)}`);

      await expectBasicClientError(response, 'Client ID is required');
    });

    it('should challenge an unknown client that attempts Basic auth', async () => {
      const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa('unknown-client:secret')}`);

      await expectBasicClientError(response, 'Client not found');
    });

    it('should challenge missing secrets presented through Basic auth', async () => {
      await createTestClient('client_secret_basic');
      const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa(`${clientId}:`)}`);

      await expectBasicClientError(response, 'Client authentication failed: missing client_secret');
    });

    it('should challenge a known client with an invalid Basic auth secret', async () => {
      await createTestClient('client_secret_basic');
      const response = await requestRefreshTokenWithAuthorization(`Basic ${btoa(`${clientId}:wrong-secret`)}`);

      await expectBasicClientError(response, 'Client authentication failed: invalid client_secret');
    });

    it('should not add a Basic challenge to form-post client authentication failures', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', 'invalid-refresh-token');
      params.append('client_id', clientId);
      params.append('client_secret', 'wrong-secret');

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).toBeNull();
      expect(await response.json<any>()).toEqual({
        error: 'invalid_client',
        error_description: 'Client authentication failed: invalid client_secret',
      });
    });

    it('should decode Basic auth credentials with form-url-encoding semantics', async () => {
      await createTestClient('client_secret_basic');
      const secretWithReservedCharacters = 'secret with spaces:and:colons';
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const updatedClient = await mockEnv.OAUTH_PROVIDER!.updateClient(clientId, {
        clientSecret: secretWithReservedCharacters,
      });
      expect(updatedClient).not.toBeNull();

      // First get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      const formEncode = (value: string) => encodeURIComponent(value).replace(/%20/g, '+');
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${formEncode(clientId)}:${formEncode(secretWithReservedCharacters)}`)}`,
        },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();
      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();
    });

    it('should revoke tokens when authorization code is reused', async () => {
      // First get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      // First exchange: should succeed and issue tokens
      const params1 = new URLSearchParams();
      params1.append('grant_type', 'authorization_code');
      params1.append('code', code);
      params1.append('redirect_uri', redirectUri);
      params1.append('client_id', clientId);
      params1.append('client_secret', clientSecret);

      const tokenRequest1 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params1.toString()
      );

      const tokenResponse1 = await oauthProvider.fetch(tokenRequest1, mockEnv, mockCtx);
      expect(tokenResponse1.status).toBe(200);

      const tokens = await tokenResponse1.json<any>();
      expect(tokens.access_token).toBeDefined();

      // Verify tokens are in KV
      const tokensBefore = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensBefore.keys.length).toBe(1);

      // reuse code: should fail with invalid_grant
      const params2 = new URLSearchParams();
      params2.append('grant_type', 'authorization_code');
      params2.append('code', code);
      params2.append('redirect_uri', redirectUri);
      params2.append('client_id', clientId);
      params2.append('client_secret', clientSecret);

      const tokenRequest2 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params2.toString()
      );

      const tokenResponse2 = await oauthProvider.fetch(tokenRequest2, mockEnv, mockCtx);
      expect(tokenResponse2.status).toBe(400);

      const error = await tokenResponse2.json<any>();
      expect(error.error).toBe('invalid_grant');
      expect(error.error_description).toBe('Authorization code already used');

      // Verify tokens from the first exchange were revoked
      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(0);

      // Verify the grant itself was also revoked
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(0);
    });

    it('should reject one of two concurrent exchanges of the same code', async () => {
      // Two token requests using the same authorization code can both read the
      // grant before either consumes it (#420): KV has no compare-and-swap, so
      // both exchanges would issue token sets. The consumption write now carries
      // a per-exchange marker and the grant is re-read after the write, so the
      // exchange whose marker did not survive is answered like a sequential
      // replay: invalid_grant, with the grant and its tokens revoked.
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      const tokenRequest = () => {
        const params = new URLSearchParams();
        params.append('grant_type', 'authorization_code');
        params.append('code', code);
        params.append('redirect_uri', redirectUri);
        params.append('client_id', clientId);
        params.append('client_secret', clientSecret);
        return createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        );
      };

      // A KV shim that forces the concurrent interleave on grant keys: both
      // exchanges read the grant before either writes it, and the post-write
      // re-read only resolves once both writes have landed. Everything else
      // (client records, token records) passes straight through.
      const inner = mockEnv.OAUTH_KV;
      let grantReads = 0;
      let grantWrites = 0;
      let sawBothReads!: () => void;
      let sawBothWrites!: () => void;
      const bothReads = new Promise<void>((resolve) => (sawBothReads = resolve));
      const bothWrites = new Promise<void>((resolve) => (sawBothWrites = resolve));

      const gated = {
        async get(key: string, options?: { type: 'text' | 'json' | 'arrayBuffer' | 'stream' }): Promise<any> {
          if (!key.startsWith('grant:')) return inner.get(key, options);
          grantReads++;
          if (grantReads === 2) sawBothReads();
          if (grantReads >= 3) await bothWrites;
          return inner.get(key, options);
        },
        async put(
          key: string,
          value: string | ArrayBuffer,
          options?: { expirationTtl?: number; expiration?: number; metadata?: unknown }
        ): Promise<void> {
          if (!key.startsWith('grant:')) return inner.put(key, value, options);
          await bothReads;
          const result = inner.put(key, value, options);
          grantWrites++;
          if (grantWrites === 2) sawBothWrites();
          return result;
        },
        delete(key: string): Promise<void> {
          return inner.delete(key);
        },
        list(options: { prefix: string; limit?: number; cursor?: string }) {
          return inner.list(options);
        },
      };
      mockEnv.OAUTH_KV = gated as unknown as typeof inner;

      let responses: Response[];
      try {
        responses = await Promise.all([
          oauthProvider.fetch(tokenRequest(), mockEnv, mockCtx),
          oauthProvider.fetch(tokenRequest(), mockEnv, mockCtx),
        ]);
      } finally {
        mockEnv.OAUTH_KV = inner;
      }

      // The race must not let both exchanges issue tokens. Depending on how the
      // two requests interleave, either exactly one exchange succeeds, or the
      // exchange that loses the fence revokes the grant family before the other
      // exchange's fence re-reads, in which case both are rejected. Both are the
      // replay policy from RFC 6749 §10.5; what must never happen is two 200s.
      const statuses = responses.map((response) => response.status).sort();
      expect(statuses).not.toEqual([200, 200]);

      for (const rejected of responses.filter((response) => response.status !== 200)) {
        const error = await rejected.json<any>();
        expect(error.error).toBe('invalid_grant');
        expect(error.error_description).toBe('Authorization code already used');
      }

      const accepted = responses.find((response) => response.status === 200);
      if (accepted) {
        const tokens = await accepted.json<any>();
        expect(tokens.access_token).toBeDefined();
      }

      // The race was detected as a replay, so the grant is revoked like a
      // sequential replay would be, leaving no grant behind.
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(0);
    });

    it('should not act on a grant when an unmatched code is submitted by another client', async () => {
      // Legitimate client obtains an auth code and exchanges it for tokens
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      const params1 = new URLSearchParams();
      params1.append('grant_type', 'authorization_code');
      params1.append('code', code);
      params1.append('redirect_uri', redirectUri);
      params1.append('client_id', clientId);
      params1.append('client_secret', clientSecret);

      const tokenRequest1 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params1.toString()
      );

      const tokenResponse1 = await oauthProvider.fetch(tokenRequest1, mockEnv, mockCtx);
      expect(tokenResponse1.status).toBe(200);

      // Tokens and grant exist after the legitimate exchange
      const tokensBefore = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensBefore.keys.length).toBe(1);
      const grantsBefore = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsBefore.keys.length).toBe(1);

      // Derive the userId:grantId prefix the way it is exposed in any issued token
      const [userId, grantId] = code.split(':');

      // Register a second, unrelated client
      const otherClientData = {
        redirect_uris: ['https://other.example.com/callback'],
        client_name: 'Other Client',
        token_endpoint_auth_method: 'client_secret_post',
      };
      const otherRegisterRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(otherClientData)
      );
      const otherRegisterResponse = await oauthProvider.fetch(otherRegisterRequest, mockEnv, mockCtx);
      const otherClient = await otherRegisterResponse.json<any>();

      // The other client submits a fabricated code that only shares the
      // userId:grantId prefix; the secret part does not match the real code
      const forgedCode = `${userId}:${grantId}:not-the-real-secret`;
      const params2 = new URLSearchParams();
      params2.append('grant_type', 'authorization_code');
      params2.append('code', forgedCode);
      params2.append('redirect_uri', 'https://other.example.com/callback');
      params2.append('client_id', otherClient.client_id);
      params2.append('client_secret', otherClient.client_secret);

      const tokenRequest2 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params2.toString()
      );

      const tokenResponse2 = await oauthProvider.fetch(tokenRequest2, mockEnv, mockCtx);
      expect(tokenResponse2.status).toBe(400);
      const error = await tokenResponse2.json<any>();
      expect(error.error).toBe('invalid_grant');
      expect(error.error_description).toBe('Invalid authorization code');

      // The legitimate grant and tokens must be untouched
      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(1);
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(1);
    });

    it('should reject token exchange without redirect_uri when not using PKCE', async () => {
      // First get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      // Now exchange the code without providing redirect_uri
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      // redirect_uri intentionally omitted
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      // Should fail because redirect_uri is required when not using PKCE
      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('redirect_uri is required when not using PKCE');
    });

    it('should reject token exchange with code_verifier when PKCE was not used in authorization', async () => {
      // First get an auth code WITHOUT using PKCE
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      // Now exchange the code and incorrectly provide a code_verifier
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('code_verifier', 'some_random_verifier_that_wasnt_used_in_auth');

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      // Should fail because code_verifier is provided but PKCE wasn't used in authorization
      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('code_verifier provided for a flow that did not use PKCE');
    });

    // Helper function for PKCE tests
    function generateRandomString(length: number): string {
      const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
      let result = '';
      const values = new Uint8Array(length);
      crypto.getRandomValues(values);
      for (let i = 0; i < length; i++) {
        result += characters.charAt(values[i] % characters.length);
      }
      return result;
    }

    // Helper function for PKCE tests
    function base64UrlEncode(str: string): string {
      return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    it('should accept token exchange without redirect_uri when using PKCE', async () => {
      // Generate PKCE code verifier and challenge
      const codeVerifier = generateRandomString(43); // Recommended length
      const encoder = new TextEncoder();
      const data = encoder.encode(codeVerifier);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      const codeChallenge = base64UrlEncode(String.fromCharCode(...hashArray));

      // First get an auth code with PKCE
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123` +
          `&code_challenge=${codeChallenge}&code_challenge_method=S256`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const url = new URL(location);
      const code = url.searchParams.get('code')!;

      // Now exchange the code without providing redirect_uri
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      // redirect_uri intentionally omitted
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('code_verifier', codeVerifier);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      // Should succeed because redirect_uri is optional when using PKCE
      expect(tokenResponse.status).toBe(200);

      const tokens = await tokenResponse.json<any>();
      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();
      expect(tokens.token_type).toBe('bearer');
      expect(tokens.expires_in).toBe(3600);
    });

    it('should accept the access token for API requests', async () => {
      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Now use the access token for an API request
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });

      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(200);

      const apiData = await apiResponse.json<any>();
      expect(apiData.success).toBe(true);
      expect(apiData.user).toEqual({ userId: 'test-user-123', username: 'TestUser' });
    });

    it('should downscope token when scope param is subset of grant scopes', async () => {
      // Get an auth code with broad scopes
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write%20profile&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code with narrower scope param
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('scope', 'read'); // Request only 'read' from granted 'read write profile'

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      expect(tokenResponse.status).toBe(200);

      const tokens = await tokenResponse.json<any>();
      expect(tokens.scope).toBe('read');
    });

    it('answers invalid_scope when a code exchange names none of the granted scopes', async () => {
      const authResponse = await oauthProvider.fetch(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read%20write&state=xyz123`
        ),
        mockEnv,
        mockCtx
      );
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;
      const tokenResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: redirectUri,
            client_id: clientId,
            client_secret: clientSecret,
            scope: 'admin',
          }).toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(400);
      expect(await tokenResponse.json<any>()).toMatchObject({
        error: 'invalid_scope',
        error_description: 'None of the requested scopes were granted',
      });
    });

    it('should silently filter invalid scopes during auth code exchange', async () => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Request scopes including one not in the grant
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('scope', 'read write delete'); // 'delete' not in grant

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      expect(tokenResponse.status).toBe(200);

      const tokens = await tokenResponse.json<any>();
      expect(tokens.scope).toBe('read write'); // 'delete' silently removed
    });

    it('should return full grant scopes when no scope param is provided', async () => {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      // No scope param

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      expect(tokenResponse.status).toBe(200);

      const tokens = await tokenResponse.json<any>();
      expect(tokens.scope).toBe('read write'); // Full grant scopes
    });
  });

  describe('Refresh Token Flow', () => {
    let clientId: string;
    let clientSecret: string;
    let refreshToken: string;

    // Helper to get through authorization and token exchange to get a refresh token
    async function getRefreshToken() {
      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
      const redirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      refreshToken = tokens.refresh_token;
    }

    beforeEach(async () => {
      await getRefreshToken();
    });

    it('should issue new tokens with refresh token', async () => {
      // Use the refresh token to get a new access token
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);

      expect(refreshResponse.status).toBe(200);

      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.access_token).toBeDefined();
      expect(newTokens.refresh_token).toBeDefined();
      expect(newTokens.refresh_token).not.toBe(refreshToken); // Should get a new refresh token

      // Verify we now have a new token in storage
      const tokenEntries = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokenEntries.keys.length).toBe(2); // The old one and the new one

      // Verify the grant was updated
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });

      expect(grant.previousRefreshTokenId).toBeDefined(); // Old refresh token should be tracked
      expect(grant.refreshTokenId).toBeDefined(); // New refresh token should be set
    });

    it('should return a retryable OAuth error when refresh grant rotation is KV rate limited', async () => {
      const originalPut = mockEnv.OAUTH_KV.put.bind(mockEnv.OAUTH_KV);
      mockEnv.OAUTH_KV.put = vi.fn(async (key: string, value: string | ArrayBuffer, options?: any) => {
        if (key.startsWith('grant:')) {
          throw new Error('KV PUT failed: 429 Too Many Requests');
        }
        return originalPut(key, value, options);
      });

      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);
      const error = await refreshResponse.json<any>();

      expect(refreshResponse.status).toBe(429);
      expect(refreshResponse.headers.get('Retry-After')).toBe('30');
      expect(error).toEqual({
        error: 'temporarily_unavailable',
        error_description: 'Token issuance is temporarily unavailable; retry shortly',
      });
    });

    it('should return a retryable OAuth error when refresh access-token write is KV rate limited', async () => {
      const originalPut = mockEnv.OAUTH_KV.put.bind(mockEnv.OAUTH_KV);
      mockEnv.OAUTH_KV.put = vi.fn(async (key: string, value: string | ArrayBuffer, options?: any) => {
        if (key.startsWith('token:')) {
          throw new Error('KV PUT failed: 429 Too Many Requests');
        }
        return originalPut(key, value, options);
      });

      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);
      const error = await refreshResponse.json<any>();

      expect(refreshResponse.status).toBe(429);
      expect(refreshResponse.headers.get('Retry-After')).toBe('30');
      expect(error).toEqual({
        error: 'temporarily_unavailable',
        error_description: 'Token issuance is temporarily unavailable; retry shortly',
      });
    });

    it('should allow using the previous refresh token once', async () => {
      // Use the refresh token to get a new access token (first refresh)
      const params1 = new URLSearchParams();
      params1.append('grant_type', 'refresh_token');
      params1.append('refresh_token', refreshToken);
      params1.append('client_id', clientId);
      params1.append('client_secret', clientSecret);

      const refreshRequest1 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params1.toString()
      );

      const refreshResponse1 = await oauthProvider.fetch(refreshRequest1, mockEnv, mockCtx);
      const newTokens1 = await refreshResponse1.json<any>();
      const newRefreshToken = newTokens1.refresh_token;

      // Now try to use the original refresh token again (simulating a retry after failure)
      const params2 = new URLSearchParams();
      params2.append('grant_type', 'refresh_token');
      params2.append('refresh_token', refreshToken); // Original token
      params2.append('client_id', clientId);
      params2.append('client_secret', clientSecret);

      const refreshRequest2 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params2.toString()
      );

      const refreshResponse2 = await oauthProvider.fetch(refreshRequest2, mockEnv, mockCtx);

      // The request should succeed
      expect(refreshResponse2.status).toBe(200);

      const newTokens2 = await refreshResponse2.json<any>();
      expect(newTokens2.access_token).toBeDefined();
      expect(newTokens2.refresh_token).toBeDefined();

      // Now the grant should have the newest refresh token and the token from the first refresh
      // as the previous token
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });

      // The previousRefreshTokenId should now be from the first refresh, not the original
      expect(grant.previousRefreshTokenId).toBeDefined();
    });

    it('should downscope token when scope param is subset of grant scopes', async () => {
      // Use the refresh token with narrower scope
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('scope', 'read'); // Grant had 'read write'

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);

      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.scope).toBe('read');
    });

    it('should silently filter invalid scopes during refresh', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      params.append('scope', 'read admin'); // 'admin' not in grant which had 'read write'

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);

      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.scope).toBe('read'); // 'admin' silently removed
    });

    it('answers invalid_scope when none of the requested scopes were granted, and keeps the grant', async () => {
      const refresh = (scope?: string) => {
        const params = new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
          client_id: clientId,
          client_secret: clientSecret,
          ...(scope === undefined ? {} : { scope }),
        });
        return oauthProvider.fetch(
          createMockRequest(
            'https://example.com/oauth/token',
            'POST',
            { 'Content-Type': 'application/x-www-form-urlencoded' },
            params.toString()
          ),
          mockEnv,
          mockCtx
        );
      };

      // Used to return 200 with an access token carrying no scope at all.
      const refused = await refresh('admin'); // the grant has 'read write'
      expect(refused.status).toBe(400);
      expect(await refused.json<any>()).toMatchObject({
        error: 'invalid_scope',
        error_description: 'None of the requested scopes were granted',
      });

      // Nothing was rotated: the same refresh token still works.
      const retried = await refresh();
      expect(retried.status).toBe(200);
      expect((await retried.json<any>()).scope).toBe('read write');
    });

    it('should return full grant scopes when no scope param on refresh', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      // No scope param

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const refreshResponse = await oauthProvider.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);

      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.scope).toBe('read write'); // Full grant scopes
    });
  });

  describe('Token exchange client binding and registered grant types', () => {
    const EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';

    function createExchangeProvider(tokenExchangeCallback?: OAuthProviderOptions<TestEnv>['tokenExchangeCallback']) {
      return new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        allowTokenExchangeGrant: true,
        ...(tokenExchangeCallback ? { tokenExchangeCallback } : {}),
      });
    }

    async function register(provider: OAuthProvider<TestEnv>, grantTypes?: string[]) {
      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            token_endpoint_auth_method: 'client_secret_post',
            ...(grantTypes ? { grant_types: grantTypes } : {}),
          })
        ),
        mockEnv,
        mockCtx
      );
      expect(response.status).toBe(201);
      return response.json<any>();
    }

    async function authorize(provider: OAuthProvider<TestEnv>, client: any) {
      const authResponse = await provider.fetch(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
            `&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}&scope=read%20write&state=s`
        ),
        mockEnv,
        mockCtx
      );
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;
      const params = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://client.example.com/callback',
        client_id: client.client_id,
        client_secret: client.client_secret,
      });
      const tokenResponse = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(200);
      return tokenResponse.json<any>();
    }

    function tokenRequest(provider: OAuthProvider<TestEnv>, client: any, fields: Record<string, string>) {
      const params = new URLSearchParams({
        client_id: client.client_id,
        client_secret: client.client_secret,
        ...fields,
      });
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    const exchange = (provider: OAuthProvider<TestEnv>, client: any, subjectToken: string) =>
      tokenRequest(provider, client, {
        grant_type: EXCHANGE_GRANT,
        subject_token: subjectToken,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      });

    it('lets the client that holds a grant exchange and refresh its own tokens', async () => {
      const provider = createExchangeProvider();
      const client = await register(provider, ['authorization_code', 'refresh_token', EXCHANGE_GRANT]);
      const tokens = await authorize(provider, client);

      expect((await exchange(provider, client, tokens.access_token)).status).toBe(200);
      expect(
        (await tokenRequest(provider, client, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token }))
          .status
      ).toBe(200);
    });

    it('rejects a cross-client exchange unless the callback allows it', async () => {
      const provider = createExchangeProvider();
      const owner = await register(provider, ['authorization_code', 'refresh_token', EXCHANGE_GRANT]);
      const other = await register(provider, ['authorization_code', 'refresh_token', EXCHANGE_GRANT]);
      const tokens = await authorize(provider, owner);

      const denied = await exchange(provider, other, tokens.access_token);
      expect(denied.status).toBe(400);
      await expect(denied.json()).resolves.toMatchObject({
        error: 'invalid_request',
        error_description: 'The subject token was issued to a different client',
      });

      const seen: Array<{ clientId: string; subjectClientId: string }> = [];
      const silentCallback = createExchangeProvider((options) => {
        seen.push({ clientId: options.clientId, subjectClientId: options.subjectClientId });
        return {};
      });
      const stillDenied = await exchange(silentCallback, other, tokens.access_token);
      expect(stillDenied.status).toBe(400);
      expect(seen).toEqual([{ clientId: other.client_id, subjectClientId: owner.client_id }]);

      const allowing = createExchangeProvider(() => ({ allowCrossClientExchange: true }));
      expect((await exchange(allowing, other, tokens.access_token)).status).toBe(200);
    });

    it('rejects the exchange grant for a client that did not register it, while refresh is implied by authorization_code', async () => {
      const provider = createExchangeProvider();
      const client = await register(provider); // RFC 7591 default: authorization_code only
      const tokens = await authorize(provider, client);

      const exchanged = await exchange(provider, client, tokens.access_token);
      expect(exchanged.status).toBe(400);
      await expect(exchanged.json()).resolves.toMatchObject({ error: 'unauthorized_client' });

      expect(
        (await tokenRequest(provider, client, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token }))
          .status
      ).toBe(200);
    });
  });

  describe('Token Exchange Flow', () => {
    let clientId: string;
    let clientSecret: string;
    let accessToken: string;
    let originalClientId: string;
    let originalClientSecret: string;

    beforeEach(() => {
      // These tests exchange a token issued to one client from a second client. The
      // provider rejects that by default; the deployment opts in through its callback.
      oauthProvider = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        accessTokenTTL: 3600,
        allowTokenExchangeGrant: true,
        tokenExchangeCallback: () => ({ allowCrossClientExchange: true }),
      });
    });

    // Helper to get an access token for testing
    async function getAccessToken() {
      // Create the original client (the one that got the token)
      const originalClientData = {
        redirect_uris: ['https://original.example.com/callback'],
        grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        client_name: 'Original Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest1 = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(originalClientData)
      );

      const registerResponse1 = await oauthProvider.fetch(registerRequest1, mockEnv, mockCtx);
      const originalClient = await registerResponse1.json<any>();
      originalClientId = originalClient.client_id;
      originalClientSecret = originalClient.client_secret;

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${originalClientId}` +
          `&redirect_uri=${encodeURIComponent('https://original.example.com/callback')}` +
          `&scope=read%20write%20admin&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', 'https://original.example.com/callback');
      params.append('client_id', originalClientId);
      params.append('client_secret', originalClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      accessToken = tokens.access_token;
    }

    // Helper to create a different client (the one making the exchange request)
    async function createExchangeClient() {
      const clientData = {
        redirect_uris: ['https://exchange.example.com/callback'],
        grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        client_name: 'Exchange Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    }

    async function rewriteSubjectAudience(audience: string | string[] | undefined): Promise<string> {
      const tokenKey = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
      const tokenData = (await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
      if (audience === undefined) delete tokenData.audience;
      else tokenData.audience = audience;
      await mockEnv.OAUTH_KV.put(tokenKey, JSON.stringify(tokenData));
      return tokenKey;
    }

    async function rewriteGrantResource(resource: string | string[] | undefined): Promise<string> {
      const grantKey = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
      const grant = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
      if (resource === undefined) delete grant.resource;
      else grant.resource = resource;
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grant));
      return grantKey;
    }

    async function exchangeAccessToken(subjectToken: string, scope?: string) {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', subjectToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      if (scope !== undefined) {
        params.append('scope', scope);
      }

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
      return response.json<any>();
    }

    beforeEach(async () => {
      await getAccessToken();
      await createExchangeClient();
    });

    it('issues a cross-client exchanged token to the requesting client, which can revoke it', async () => {
      const token = (body: Record<string, string>) =>
        oauthProvider.fetch(
          createMockRequest(
            'https://example.com/oauth/token',
            'POST',
            {
              'Content-Type': 'application/x-www-form-urlencoded',
              Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
            },
            new URLSearchParams(body).toString()
          ),
          mockEnv,
          mockCtx
        );
      const api = (bearer: string) =>
        oauthProvider.fetch(
          createMockRequest('https://example.com/api/test', 'GET', { Authorization: `Bearer ${bearer}` }),
          mockEnv,
          mockCtx
        );

      const exchanged = await (
        await token({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        })
      ).json<any>();

      // RFC 8693: issued to the client that asked, although it lives on the original client's grant.
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const summary = await mockEnv.OAUTH_PROVIDER!.unwrapToken(exchanged.access_token);
      expect(summary?.grant.clientId).toBe(clientId);
      expect(clientId).not.toBe(originalClientId);

      // So the requesting client can revoke what it was given; the original client's token is untouched.
      expect((await token({ token: exchanged.access_token })).status).toBe(200);
      expect((await api(exchanged.access_token)).status).toBe(401);
      expect((await api(accessToken)).status).toBe(200);
    });

    it('should exchange an access token for a new one via HTTP endpoint', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(200);

      const newTokens = await exchangeResponse.json<any>();
      expect(newTokens.access_token).toBeDefined();
      expect(newTokens.access_token).not.toBe(accessToken); // Should be a new token
      expect(newTokens.token_type).toBe('bearer');
      expect(newTokens.issued_token_type).toBe('urn:ietf:params:oauth:token-type:access_token');
      expect(newTokens.expires_in).toBeDefined();
      expect(newTokens.scope).toBe('read write admin'); // Should preserve original scopes

      // Verify new token works
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });
      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);
      expect(apiResponse.status).toBe(200);

      // Verify original token still works
      const originalApiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${accessToken}`,
      });
      const originalApiResponse = await oauthProvider.fetch(originalApiRequest, mockEnv, mockCtx);
      expect(originalApiResponse.status).toBe(200);
    });

    it('should exchange token with narrowed scopes', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('scope', 'read write'); // Narrow from 'read write admin'

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(200);

      const newTokens = await exchangeResponse.json<any>();
      expect(newTokens.scope).toBe('read write'); // Should have narrowed scopes
    });

    it("should inherit a subject token's scopes across chained exchanges", async () => {
      const narrowedToken = await exchangeAccessToken(accessToken, 'read');
      expect(narrowedToken.scope).toBe('read');

      const inheritedToken = await exchangeAccessToken(narrowedToken.access_token);
      expect(inheritedToken.scope).toBe('read');
    });

    it("should filter chained exchange scopes against the subject token's scopes", async () => {
      const narrowedToken = await exchangeAccessToken(accessToken, 'read');
      expect(narrowedToken.scope).toBe('read');

      const filteredToken = await exchangeAccessToken(narrowedToken.access_token, 'read write admin');
      expect(filteredToken.scope).toBe('read');
    });

    it('answers invalid_scope when a token exchange names none of the subject token scopes', async () => {
      const params = new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: accessToken,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        scope: 'delete',
      });
      const exchangeResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(exchangeResponse.status).toBe(400);
      expect(await exchangeResponse.json<any>()).toMatchObject({
        error: 'invalid_scope',
        error_description: 'None of the requested scopes were granted',
      });
    });

    it('should silently remove invalid scopes from token exchange', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('scope', 'read write admin delete'); // 'delete' not in original, should be silently removed

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(200);

      const newTokens = await exchangeResponse.json<any>();
      // Should return only valid scopes, invalid 'delete' scope should be silently removed
      expect(newTokens.scope).toBe('read write admin');
    });

    it('should exchange token with shorter TTL', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('expires_in', '1800'); // 30 minutes instead of default 1 hour

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(200);

      const newTokens = await exchangeResponse.json<any>();
      expect(newTokens.expires_in).toBe(1800);
    });

    it('should reject (not crash) exchanging a subject token with less than 60s remaining', async () => {
      // Same root cause as the refresh near-expiry bug (#233): the issued token's TTL is
      // clamped to the subject token's remaining lifetime, so a subject token in its final
      // <60s would produce an access token whose expiration KV rejects with a 400.
      const tokenEntries = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      const subjectTokenKey = tokenEntries.keys[0].name;
      const subjectTokenData = await mockEnv.OAUTH_KV.get(subjectTokenKey, { type: 'json' });
      // Still valid (not yet expired) but inside the 60s window.
      subjectTokenData.expiresAt = Math.floor(Date.now() / 1000) + 30;
      await mockEnv.OAUTH_KV.put(subjectTokenKey, JSON.stringify(subjectTokenData));

      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);
      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Subject token is too close to expiry to exchange');
    });

    it('should reject (not crash) a token exchange requesting expires_in below 60s', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('expires_in', '30'); // below KV's 60s minimum

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);
      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Requested token lifetime must be at least 60 seconds');
    });

    it('should reject token exchange with invalid subject token', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', 'invalid:token:here');
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);

      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
    });

    it('should reject token exchange without subject_token', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);

      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
    });

    it('should reject token exchange with unsupported subject_token_type', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:refresh_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);

      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
    });

    it('should reject token exchange with unsupported requested_token_type', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:refresh_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params.toString()
      );

      const exchangeResponse = await oauthProvider.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(exchangeResponse.status).toBe(400);

      const error = await exchangeResponse.json<any>();
      expect(error.error).toBe('invalid_request');
    });

    it('should exchange token via OAuthHelpers.exchangeToken', async () => {
      const helpers = mockEnv.OAUTH_PROVIDER as OAuthHelpers;

      const newToken = await helpers.exchangeToken({
        subjectToken: accessToken,
      });

      expect(newToken.access_token).toBeDefined();
      expect(newToken.access_token).not.toBe(accessToken);
      expect(newToken.token_type).toBe('bearer');
      expect(newToken.expires_in).toBeDefined();
    });

    it('should preserve a subject audience that is absent from a legacy grant when resource is omitted', async () => {
      const subjectResource = 'https://example.com';
      await rewriteSubjectAudience(subjectResource);
      const grantKey = await rewriteGrantResource(undefined);

      const exchanged = await (mockEnv.OAUTH_PROVIDER as OAuthHelpers).exchangeToken({ subjectToken: accessToken });

      expect(exchanged.resource).toBe(subjectResource);
      const grant = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
      expect(grant.resource).toBeUndefined();
    });

    it('should not expand a subject audience from its broader grant when resource is omitted', async () => {
      const resourceA = 'https://example.com';
      const resourceB = 'https://api.example.com/b';
      await rewriteSubjectAudience(resourceA);
      await rewriteGrantResource([resourceA, resourceB]);

      const exchanged = await (mockEnv.OAUTH_PROVIDER as OAuthHelpers).exchangeToken({ subjectToken: accessToken });

      expect(exchanged.resource).toBe(resourceA);
    });

    it('should exchange token via OAuthHelpers with narrowed scopes', async () => {
      const helpers = mockEnv.OAUTH_PROVIDER as OAuthHelpers;

      const newToken = await helpers.exchangeToken({
        subjectToken: accessToken,
        scope: ['read', 'write'],
      });

      expect(newToken.scope).toBe('read write');
    });

    it('should not let a broader grant expand beyond the subject token audience', async () => {
      const resourceA = 'https://example.com';
      const resourceB = 'https://api.example.com/b';
      await rewriteSubjectAudience(resourceA);
      await rewriteGrantResource([resourceA, resourceB]);
      const tokenCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys.length;

      await expect(
        (mockEnv.OAUTH_PROVIDER as OAuthHelpers).exchangeToken({
          subjectToken: accessToken,
          aud: resourceB,
        })
      ).rejects.toMatchObject({ code: 'invalid_target' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(tokenCountBefore);
    });

    it('should exchange token via OAuthHelpers with custom TTL', async () => {
      const helpers = mockEnv.OAUTH_PROVIDER as OAuthHelpers;

      const newToken = await helpers.exchangeToken({
        subjectToken: accessToken,
        expiresIn: 1800,
      });

      expect(newToken.expires_in).toBe(1800);
    });

    it('should reject OAuthHelpers.exchangeToken with invalid token', async () => {
      const helpers = mockEnv.OAUTH_PROVIDER as OAuthHelpers;

      await expect(
        helpers.exchangeToken({
          subjectToken: 'invalid:token:here',
        })
      ).rejects.toThrow();
    });

    it('should silently remove invalid scopes from OAuthHelpers.exchangeToken', async () => {
      const helpers = mockEnv.OAUTH_PROVIDER as OAuthHelpers;

      const tokenResponse = await helpers.exchangeToken({
        subjectToken: accessToken,
        scope: ['read', 'write', 'admin', 'delete'], // 'delete' not in original, should be silently removed
      });

      // Should return only valid scopes, invalid 'delete' scope should be silently removed
      expect(tokenResponse.scope).toBe('read write admin');
    });

    it('should call tokenExchangeCallback during token exchange', async () => {
      let callbackInvoked = false;
      let callbackOptions: any = null;

      const providerWithCallback = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        allowTokenExchangeGrant: true,
        tokenExchangeCallback: async (options) => {
          callbackInvoked = true;
          callbackOptions = options;
          return {
            accessTokenProps: { ...options.props, exchanged: true },
            // The exchanging client differs from the grant's client in this test.
            allowCrossClientExchange: true,
          };
        },
      });

      // Get a token with this provider
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${originalClientId}` +
          `&redirect_uri=${encodeURIComponent('https://original.example.com/callback')}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      const params1 = new URLSearchParams();
      params1.append('grant_type', 'authorization_code');
      params1.append('code', code);
      params1.append('redirect_uri', 'https://original.example.com/callback');
      params1.append('client_id', originalClientId);
      params1.append('client_secret', originalClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params1.toString()
      );

      const tokenResponse = await providerWithCallback.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      const tokenToExchange = tokens.access_token;

      // Reset callback tracking before token exchange
      callbackInvoked = false;
      callbackOptions = null;

      // Now exchange it
      const params2 = new URLSearchParams();
      params2.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params2.append('subject_token', tokenToExchange);
      params2.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params2.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const exchangeRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
        },
        params2.toString()
      );

      await providerWithCallback.fetch(exchangeRequest, mockEnv, mockCtx);

      expect(callbackInvoked).toBe(true);
      expect(callbackOptions).toBeDefined();
      expect(callbackOptions.grantType).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
      expect(callbackOptions.scope).toEqual(['read', 'write']); // Grant scopes
      expect(callbackOptions.requestedScope).toEqual(['read', 'write']); // Requested scopes (no downscoping in this test)
    });
  });

  describe('Enterprise-Managed Authorization JWT Bearer Grant', () => {
    let privateKey: CryptoKey;
    let publicJwk: TestJsonWebKey;
    let clientId: string;
    let clientSecret: string;
    let enterpriseProvider: OAuthProvider<TestEnv>;
    const issuer = 'https://idp.example.com';
    const resource = 'https://example.com/api';

    beforeEach(async () => {
      const key = await createRsaJwtKey();
      privateKey = key.privateKey;
      publicJwk = key.publicJwk;

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
        if (input === `${issuer}/jwks.json`) {
          return new Response(JSON.stringify({ keys: [publicJwk] }), {
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('not found', { status: 404 });
      });

      enterpriseProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        accessTokenTTL: 3600,
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async ({ claims, requestedScope }) => ({
            userId: `enterprise-${claims.sub}`,
            scope: requestedScope,
            metadata: { enterpriseIssuer: claims.iss, enterpriseSubject: claims.sub },
            props: { enterprise: true, subject: claims.sub, email: claims.email },
          }),
        },
      });

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Enterprise Client',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );

      const registerResponse = await enterpriseProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    async function createAssertion(overrides: Record<string, unknown> = {}, header: Record<string, unknown> = {}) {
      const now = Math.floor(Date.now() / 1000);
      return signJwt(
        privateKey,
        {
          iss: issuer,
          sub: 'employee-123',
          aud: 'https://example.com',
          resource,
          client_id: clientId,
          jti: crypto.randomUUID(),
          iat: now,
          exp: now + 300,
          scope: 'read write',
          email: 'employee@example.com',
          ...overrides,
        },
        header
      );
    }

    async function exchangeAssertion(
      assertion: string,
      id = clientId,
      secret = clientSecret,
      requestedResources: string[] = []
    ) {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      requestedResources.forEach((requestedResource) => params.append('resource', requestedResource));

      return enterpriseProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${id}:${secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    it('should advertise jwt-bearer grant and id-jag profile only when enterprise-managed authorization is enabled', async () => {
      const enabledResponse = await enterpriseProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const enabledMetadata = await enabledResponse.json<any>();
      expect(enabledMetadata.grant_types_supported).toContain('urn:ietf:params:oauth:grant-type:jwt-bearer');
      expect(enabledMetadata.authorization_grant_profiles_supported).toEqual([
        'urn:ietf:params:oauth:grant-profile:id-jag',
      ]);

      const defaultResponse = await oauthProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const defaultMetadata = await defaultResponse.json<any>();
      expect(defaultMetadata.grant_types_supported).not.toContain('urn:ietf:params:oauth:grant-type:jwt-bearer');
      expect(defaultMetadata.authorization_grant_profiles_supported).toBeUndefined();
    });

    it("should exchange an ID-JAG whose remaining lifetime is under KV's minimum expiration", async () => {
      const now = Math.floor(Date.now() / 1000);
      const tokenResponse = await exchangeAssertion(await createAssertion({ iat: now, exp: now + 30 }));

      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();
      expect(tokens.access_token).toBeDefined();
    });

    it('should exchange a valid ID-JAG for an access token with mapped props', async () => {
      const tokenResponse = await exchangeAssertion(await createAssertion());
      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();

      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeUndefined();
      expect(tokens.token_type).toBe('bearer');
      expect(tokens.expires_in).toBeGreaterThan(0);
      expect(tokens.scope).toBe('read write');
      expect(tokens.resource).toBe(resource);

      const apiResponse = await enterpriseProvider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${tokens.access_token}`,
        }),
        mockEnv,
        mockCtx
      );
      expect(apiResponse.status).toBe(200);
      const apiResult = await apiResponse.json<any>();
      expect(apiResult.user).toEqual({
        enterprise: true,
        subject: 'employee-123',
        email: 'employee@example.com',
      });
    });

    it("should send a User-Agent when fetching the issuer's JWKS", async () => {
      // Workers' fetch sends no User-Agent, and WAFs such as AWS CloudFront's refuse requests without one.
      const tokenResponse = await exchangeAssertion(await createAssertion());
      expect(tokenResponse.status).toBe(200);

      expect(globalThis.fetch).toHaveBeenCalledWith(
        `${issuer}/jwks.json`,
        expect.objectContaining({
          headers: expect.objectContaining({
            'User-Agent': `workers-oauth-provider/${version} (+https://github.com/cloudflare/workers-oauth-provider)`,
          }),
        })
      );
    });

    it('should use the configured resource when the ID-JAG omits its optional resource claim', async () => {
      const tokenResponse = await exchangeAssertion(await createAssertion({ resource: undefined }));
      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<{ access_token?: string; resource?: string }>();

      expect(tokens.access_token).toBeDefined();
      expect(tokens.resource).toBe(resource);

      const apiResponse = await enterpriseProvider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${tokens.access_token}`,
        }),
        mockEnv,
        mockCtx
      );
      expect(apiResponse.status).toBe(200);
    });

    it('should accept an explicit canonical token-request resource for enterprise-managed authorization', async () => {
      const tokenResponse = await exchangeAssertion(await createAssertion(), clientId, clientSecret, [resource]);

      expect(tokenResponse.status).toBe(200);
      await expect(tokenResponse.json()).resolves.toMatchObject({ resource });
    });

    it('should treat a repeated identical token-request resource as that one resource (RFC 8707 §2.1)', async () => {
      const tokenResponse = await exchangeAssertion(await createAssertion(), clientId, clientSecret, [
        resource,
        resource,
      ]);

      expect(tokenResponse.status).toBe(200);
      await expect(tokenResponse.json()).resolves.toMatchObject({ resource });
    });

    it.each([
      ['mismatched', ['https://example.com/other-resource']],
      ['malformed', ['not an absolute URI']],
      ['multiple', [resource, 'https://example.com/other-resource']],
    ])('should reject a %s explicit token-request resource before EMA mutation', async (_label, resources) => {
      const tokenResponse = await exchangeAssertion(await createAssertion(), clientId, clientSecret, resources);

      expect(tokenResponse.status).toBe(400);
      await expect(tokenResponse.json()).resolves.toMatchObject({ error: 'invalid_target' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'enterprise-jti:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('should canonicalize a case-variant signed resource before EMA issuance', async () => {
      const tokenResponse = await exchangeAssertion(await createAssertion({ resource: 'HTTPS://EXAMPLE.COM/api' }));

      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<{ access_token: string; resource: string }>();
      expect(tokens.resource).toBe(resource);

      const grantKey = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
      const grant = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
      expect(grant.resource).toBe(resource);

      const tokenKey = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
      const token = (await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
      expect(token.audience).toBe(resource);
    });

    it('should require the exact configured resource for enterprise-managed authorization', async () => {
      const jtiCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'enterprise-jti:' })).keys.length;
      const tokenResponse = await exchangeAssertion(
        await createAssertion({ resource: 'https://example.com/other-resource' })
      );

      expect(tokenResponse.status).toBe(400);
      await expect(tokenResponse.json()).resolves.toMatchObject({ error: 'invalid_target' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'enterprise-jti:' })).keys).toHaveLength(jtiCountBefore);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });
    it('should accept ES256 assertions when the trusted issuer allows ES256', async () => {
      const ecKey = await createEcJwtKey();
      privateKey = ecKey.privateKey;
      publicJwk = ecKey.publicJwk;

      const esProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['ES256'] }),
          mapClaims: async ({ requestedScope }) => ({
            userId: 'enterprise-employee-123',
            scope: requestedScope,
            metadata: null,
            props: { enterprise: true },
          }),
        },
      });

      const registerResponse = await esProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Enterprise Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<any>();
      const assertion = await createAssertion({ client_id: client.client_id }, { alg: 'ES256', kid: 'ec-key' });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);

      const response = await esProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      const tokens = await response.json<any>();

      expect(response.status).toBe(200);
      expect(tokens.access_token).toBeDefined();
      expect(tokens.scope).toBe('read write');
    });

    it('should reject jwt-bearer grant when enterprise-managed authorization is disabled', async () => {
      const assertion = await createAssertion();
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      params.append('resource', 'https://example.com/other-resource');

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'unsupported_grant_type' });
    });

    it('should reject assertions with invalid typ', async () => {
      const response = await exchangeAssertion(await createAssertion({}, { typ: 'JWT' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject missing or malformed assertions', async () => {
      const missingParams = new URLSearchParams();
      missingParams.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');

      const missingResponse = await enterpriseProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          missingParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(missingResponse.status).toBe(400);
      expect(await missingResponse.json<any>()).toMatchObject({ error: 'invalid_request' });

      const malformedResponse = await exchangeAssertion('not-a-jwt');
      expect(malformedResponse.status).toBe(400);
      expect(await malformedResponse.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject alg none assertions', async () => {
      const response = await exchangeAssertion(await createAssertion({}, { alg: 'none' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions with invalid audience', async () => {
      const response = await exchangeAssertion(await createAssertion({ aud: 'https://other.example.com' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions with multiple audiences without writing authorization state', async () => {
      const response = await exchangeAssertion(
        await createAssertion({ aud: ['https://example.com', 'https://other.example.com'] })
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toEqual({ error: 'invalid_grant', error_description: 'Invalid assertion' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it.each([
      ['authorization_details', []],
      ['cnf', { jkt: 'thumbprint' }],
    ])('should fail closed on unsupported %s without writing authorization state', async (claim, value) => {
      const response = await exchangeAssertion(await createAssertion({ [claim]: value }));

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toEqual({ error: 'invalid_grant', error_description: 'Invalid assertion' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);
    });

    it('should reject assertions from unknown issuers', async () => {
      const response = await exchangeAssertion(await createAssertion({ iss: 'https://unknown-idp.example.com' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions for a different client_id', async () => {
      const response = await exchangeAssertion(await createAssertion({ client_id: 'other-client' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions for an unacceptable resource', async () => {
      const response = await exchangeAssertion(await createAssertion({ resource: 'https://evil.example.com/api' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_target' });
    });

    it('should reject assertions with invalid OAuth scope-token characters', async () => {
      const response = await exchangeAssertion(await createAssertion({ scope: 'read "write"' }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject expired assertions', async () => {
      const now = Math.floor(Date.now() / 1000);
      const response = await exchangeAssertion(await createAssertion({ iat: now - 600, exp: now - 1 }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions with excessive lifetimes', async () => {
      const now = Math.floor(Date.now() / 1000);
      const response = await exchangeAssertion(await createAssertion({ iat: now, exp: now + 3600 }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject assertions issued too far in the future', async () => {
      const now = Math.floor(Date.now() / 1000);
      const response = await exchangeAssertion(await createAssertion({ iat: now + 120, exp: now + 300 }));
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject replayed assertion jti values', async () => {
      const assertion = await createAssertion({ jti: 'fixed-jti' });
      const firstResponse = await exchangeAssertion(assertion);
      expect(firstResponse.status).toBe(200);

      const secondResponse = await exchangeAssertion(assertion);
      expect(secondResponse.status).toBe(400);
      expect(await secondResponse.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('catches mapClaims exceptions and emits a graceful invalid_grant', async () => {
      const throwingProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        accessTokenTTL: 3600,
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async () => {
            throw new Error('mapper exploded');
          },
        },
      });

      const reg = await throwingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Throwing',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const throwClient = await reg.json<any>();

      const assertion = await createAssertion({ client_id: throwClient.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      const response = await throwingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${throwClient.client_id}:${throwClient.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('surfaces the typed EMA reason to onError.internal without leaking on the wire', async () => {
      const captured: Array<Parameters<NonNullable<ConstructorParameters<typeof OAuthProvider>[0]['onError']>>[0]> = [];
      const observableProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        accessTokenTTL: 3600,
        resourceMetadata: { resource },
        onError: (error) => {
          captured.push(error);
        },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async () => ({ userId: 'u', scope: [], props: {} }),
        },
      });

      // Register a client against the observable provider.
      const registerResponse = await observableProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Observable',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const obsClient = await registerResponse.json<any>();

      // Send a malformed assertion to trigger a generic invalid_grant.
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', 'this.is.notvalid');
      const tokenResponse = await observableProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${obsClient.client_id}:${obsClient.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      // Wire response stays generic — no internal leak.
      const wireBody = await tokenResponse.json<any>();
      expect(wireBody).toEqual({ error: 'invalid_grant', error_description: 'Invalid assertion' });
      expect(JSON.stringify(wireBody)).not.toContain('assertion_malformed');
      expect(JSON.stringify(wireBody)).not.toContain('internal');

      // onError receives the typed reason out-of-band.
      expect(captured).toHaveLength(1);
      expect(captured[0].internal).toEqual({
        category: 'enterprise-managed-authorization',
        reason: 'assertion_malformed',
        detail: { reason: 'assertion_malformed' },
      });
    });

    it('should reject assertions signed by an unknown key', async () => {
      const otherKey = await createRsaJwtKey('other-key');
      const now = Math.floor(Date.now() / 1000);
      const assertion = await signJwt(
        otherKey.privateKey,
        {
          iss: issuer,
          sub: 'employee-123',
          aud: 'https://example.com',
          resource,
          client_id: clientId,
          jti: crypto.randomUUID(),
          iat: now,
          exp: now + 300,
          scope: 'read',
        },
        { kid: 'other-key' }
      );

      const response = await exchangeAssertion(assertion);
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should downscope requested and mapped scopes to assertion scopes', async () => {
      const downscopingProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async ({ requestedScope }) => ({
            userId: 'employee-123',
            scope: [...requestedScope, 'admin'],
            metadata: null,
            props: { ok: true },
          }),
        },
      });

      const registerResponse = await downscopingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Enterprise Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<any>();
      const assertion = await createAssertion({ client_id: client.client_id, scope: 'read write' });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      params.append('scope', 'read admin');

      const response = await downscopingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      const tokens = await response.json<any>();
      expect(response.status).toBe(200);
      expect(tokens.scope).toBe('read');
    });

    /** A provider with the shared EMA defaults, `overrides` merged over them, and one registered client. */
    async function createEnterpriseProviderWith(
      overrides: Partial<OAuthProviderOptions<TestEnv>['enterpriseManagedAuthorization'] & object> = {},
      providerOverrides: Partial<OAuthProviderOptions<TestEnv>> = {}
    ) {
      const provider = new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        ...providerOverrides,
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async ({ claims, requestedScope }) => ({
            userId: `enterprise-${claims.sub}`,
            scope: requestedScope,
            props: { subject: claims.sub },
          }),
          ...overrides,
        },
      });
      const registerResponse = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<{ client_id: string; client_secret: string }>();
      return { provider, client };
    }

    function redeem(
      provider: OAuthProvider<TestEnv>,
      client: { client_id: string; client_secret: string },
      assertion: string,
      scope?: string
    ) {
      const params = new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion,
        ...(scope === undefined ? {} : { scope }),
      });
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    it('should cap requested and mapped scopes at scopesSupported when the assertion has no scope', async () => {
      let mapperSaw: string[] | undefined;
      const { provider, client } = await createEnterpriseProviderWith(
        {
          mapClaims: async ({ requestedScope }) => {
            mapperSaw = requestedScope;
            return { userId: 'employee-123', scope: [...requestedScope, 'admin'], props: {} };
          },
        },
        { scopesSupported: ['read', 'write'] }
      );
      const assertion = await createAssertion({ client_id: client.client_id, scope: undefined });

      const response = await redeem(provider, client, assertion, 'read delete');

      expect(response.status).toBe(200);
      expect(mapperSaw).toEqual(['read']);
      await expect(response.json()).resolves.toMatchObject({ scope: 'read' });
    });

    it('should answer invalid_scope, without consuming the assertion, when no requested scope can be granted', async () => {
      const { provider, client } = await createEnterpriseProviderWith({}, { scopesSupported: ['read'] });
      const assertion = await createAssertion({ client_id: client.client_id, scope: 'read write' });

      const refused = await redeem(provider, client, assertion, 'write');
      expect(refused.status).toBe(400);
      await expect(refused.json()).resolves.toMatchObject({ error: 'invalid_scope' });

      // The same assertion still works with a scope it can have.
      const retried = await redeem(provider, client, assertion, 'read');
      expect(retried.status).toBe(200);
      await expect(retried.json()).resolves.toMatchObject({ scope: 'read' });
    });

    it('should leave mapped scopes alone when scopesSupported is not configured', async () => {
      const { provider, client } = await createEnterpriseProviderWith({
        mapClaims: async () => ({ userId: 'employee-123', scope: ['anything'], props: {} }),
      });
      const assertion = await createAssertion({ client_id: client.client_id, scope: undefined });

      const response = await redeem(provider, client, assertion);

      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ scope: 'anything' });
    });

    it('should report the issued grant to onTokenIssued before responding', async () => {
      const events: EmaTokenIssuedEvent<TestEnv>[] = [];
      const { provider, client } = await createEnterpriseProviderWith({
        onTokenIssued: async (event) => {
          // The grant is already stored when the hook runs.
          const stored = await event.env.OAUTH_KV.get(`grant:${event.userId}:${event.grantId}`);
          expect(stored).not.toBeNull();
          events.push(event);
        },
      });
      const assertion = await createAssertion({ client_id: client.client_id });

      const response = await redeem(provider, client, assertion);

      expect(response.status).toBe(200);
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        userId: 'enterprise-employee-123',
        resource,
        scope: ['read', 'write'],
        expiresIn: expect.any(Number),
        claims: expect.objectContaining({ iss: issuer, sub: 'employee-123', email: 'employee@example.com' }),
        clientInfo: expect.objectContaining({ clientId: client.client_id }),
      });
      expect(JSON.stringify(events[0])).not.toContain(assertion);
    });

    it('should propagate an onTokenIssued error instead of returning the token', async () => {
      const { provider, client } = await createEnterpriseProviderWith({
        onTokenIssued: async () => {
          throw new Error('audit log unavailable');
        },
      });
      const assertion = await createAssertion({ client_id: client.client_id });

      // Like other unexpected callback errors it propagates, so the Worker answers 500.
      await expect(redeem(provider, client, assertion)).rejects.toThrow('audit log unavailable');
    });

    it('should propagate an OAuthError from onTokenIssued as an unexpected error, not a 400', async () => {
      const auditError = new OAuthError('invalid_request', { description: 'audit rejected the grant' });
      const { provider, client } = await createEnterpriseProviderWith({
        onTokenIssued: async () => {
          throw auditError;
        },
      });
      const assertion = await createAssertion({ client_id: client.client_id });

      const failure = await redeem(provider, client, assertion).then(
        () => undefined,
        (error: unknown) => error
      );
      expect(failure).toBeInstanceOf(Error);
      expect(failure).not.toBeInstanceOf(OAuthError);
      expect((failure as Error).message).toContain('onTokenIssued threw: audit rejected the grant');
      expect((failure as Error & { cause?: unknown }).cause).toBe(auditError);
    });

    it('should reject a non-function onTokenIssued at construction time', () => {
      expect(
        () =>
          new OAuthProvider<TestEnv>({
            apiRoute: ['/api/'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource },
            enterpriseManagedAuthorization: {
              trustedIssuers: async () => null,
              mapClaims: async () => null,
              onTokenIssued: 'log' as unknown as () => void,
            },
          })
      ).toThrow('enterpriseManagedAuthorization.onTokenIssued must be a function');
    });

    it('should not verify an assertion with keys cached from a different JWKS URL for the same issuer', async () => {
      // Two tenant rows can name one issuer with different JWKS URLs. Keys cached for one must
      // never verify an assertion the resolver routed to the other.
      const other = await createRsaJwtKey('test-key');
      vi.mocked(globalThis.fetch).mockImplementation(async (input) => {
        if (input === `${issuer}/jwks.json`) return Response.json({ keys: [publicJwk] });
        if (input === `${issuer}/other-jwks.json`) return Response.json({ keys: [other.publicJwk] });
        return new Response('not found', { status: 404 });
      });
      let jwksUri = `${issuer}/jwks.json`;
      const { provider, client } = await createEnterpriseProviderWith({
        trustedIssuers: async () => ({ issuer, jwksUri, algorithms: ['RS256'] }),
      });

      const first = await redeem(provider, client, await createAssertion({ client_id: client.client_id }));
      expect(first.status).toBe(200);

      // Same issuer and kid, but now routed to a JWKS that holds a different key. An assertion
      // signed with the first key must fail, and one signed with the second must succeed.
      jwksUri = `${issuer}/other-jwks.json`;
      const signedWithFirstKey = await redeem(provider, client, await createAssertion({ client_id: client.client_id }));
      expect(signedWithFirstKey.status).toBe(400);

      const now = Math.floor(Date.now() / 1000);
      const signedWithSecondKey = await signJwt(other.privateKey, {
        iss: issuer,
        sub: 'employee-123',
        aud: 'https://example.com',
        resource,
        client_id: client.client_id,
        jti: crypto.randomUUID(),
        iat: now,
        exp: now + 300,
      });
      const second = await redeem(provider, client, signedWithSecondKey);
      expect(second.status).toBe(200);
    });

    it('should reject mapped scopes with invalid OAuth scope-token characters', async () => {
      const invalidScopeProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async () => ({
            userId: 'employee-123',
            scope: ['read', 'bad scope'],
            metadata: null,
            props: { ok: true },
          }),
        },
      });

      const registerResponse = await invalidScopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Enterprise Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<any>();
      const assertion = await createAssertion({ client_id: client.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);

      const response = await invalidScopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should reject public clients for enterprise-managed authorization', async () => {
      const publicRegisterResponse = await enterpriseProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://public.example.com/callback'],
            client_name: 'Public Enterprise Client',
            token_endpoint_auth_method: 'none',
          })
        ),
        mockEnv,
        mockCtx
      );
      const publicClient = await publicRegisterResponse.json<any>();
      const assertion = await createAssertion({ client_id: publicClient.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      params.append('client_id', publicClient.client_id);

      const response = await enterpriseProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(401);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_client' });
    });

    it('should allow public clients for enterprise-managed authorization when allowPublicClients is enabled', async () => {
      const publicClientProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        accessTokenTTL: 3600,
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          allowPublicClients: true,
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async ({ claims, requestedScope }) => ({
            userId: `enterprise-${claims.sub}`,
            scope: requestedScope,
            metadata: { enterpriseIssuer: claims.iss, enterpriseSubject: claims.sub },
            props: { enterprise: true, subject: claims.sub, email: claims.email },
          }),
        },
      });

      const publicRegisterResponse = await publicClientProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://public.example.com/callback'],
            client_name: 'Public Enterprise Client',
            token_endpoint_auth_method: 'none',
          })
        ),
        mockEnv,
        mockCtx
      );
      const publicClient = await publicRegisterResponse.json<any>();
      expect(publicClient.client_secret).toBeUndefined();

      const assertion = await createAssertion({ client_id: publicClient.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);
      params.append('client_id', publicClient.client_id);

      const response = await publicClientProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
      const tokenResponse = await response.json<any>();
      expect(tokenResponse.access_token).toBeDefined();
      expect(tokenResponse.token_type).toBe('bearer');
    });

    it('should deny issuance when mapClaims returns null', async () => {
      const denyingProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async () => null,
        },
      });

      const registerResponse = await denyingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Enterprise Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<any>();
      const assertion = await createAssertion({ client_id: client.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);

      const response = await denyingProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });

    it('should require trustedIssuers to be a resolver function at construction time', () => {
      const baseOptions = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
      };

      expect(
        () =>
          new OAuthProvider({
            ...baseOptions,
            enterpriseManagedAuthorization: {
              // @ts-expect-error — old static-array shape no longer accepted
              trustedIssuers: [{ issuer, jwksUri: `${issuer}/jwks.json` }],
              mapClaims: async () => ({ userId: 'user', scope: [], props: null }),
            },
          })
      ).toThrow(/must be a resolver function/);
    });

    it('should reject EMA configuration without resourceMetadata.resource', () => {
      const optionsWithoutResource = {
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json` }),
          mapClaims: async () => ({ userId: 'user', scope: [], props: null }),
        },
      };

      expect(() => new BaseOAuthProvider(optionsWithoutResource as unknown as OAuthProviderOptions<TestEnv>)).toThrow(
        /resourceMetadata\.resource/
      );
    });

    it('should reject mapped user IDs that cannot be represented in opaque token format', async () => {
      const colonUserProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource },
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => ({ issuer, jwksUri: `${issuer}/jwks.json`, algorithms: ['RS256'] }),
          mapClaims: async ({ claims, requestedScope }) => ({
            userId: `${claims.iss}:${claims.sub}`,
            scope: requestedScope,
            metadata: null,
            props: { ok: true },
          }),
        },
      });

      const registerResponse = await colonUserProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'Enterprise Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );
      const client = await registerResponse.json<any>();
      const assertion = await createAssertion({ client_id: client.client_id });
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:jwt-bearer');
      params.append('assertion', assertion);

      const response = await colonUserProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
    });
  });

  describe('Refresh Token TTL', () => {
    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    beforeEach(async () => {
      // Create a client for testing
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
      redirectUri = 'https://client.example.com/callback';
    });

    it('should not issue refresh token when TTL is 0', async () => {
      // Create provider with refreshTokenTTL = 0 (no refresh tokens)
      const providerNoRefresh = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 0, // No refresh tokens
      });

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerNoRefresh.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerNoRefresh.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Should have access token but no refresh token
      expect(tokens.access_token).toBeDefined();
      expect(tokens.expires_in).toBe(3600);
      expect(tokens.refresh_token).toBeUndefined();

      // With nothing to refresh it, the grant expires with its access token instead of staying in KV for good.
      const [grantKey] = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys.map((key) => key.name);
      const { expiresAt } = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as { expiresAt?: number };
      expect(expiresAt).toBeGreaterThanOrEqual(Math.floor(Date.now() / 1000) + 3600 - 5);
      expect(expiresAt).toBeLessThanOrEqual(Math.floor(Date.now() / 1000) + 3600 + 5);
      mockEnv.OAUTH_KV.advanceTime(3601 * 1000);
      expect(await mockEnv.OAUTH_KV.get(grantKey)).toBeNull();
    });

    it('should allow callback to enable refresh tokens when globally disabled', async () => {
      // Create provider with globally disabled refresh tokens, but callback can enable them
      const providerWithCallback = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 0, // Globally disabled
        tokenExchangeCallback: async (options) => {
          if (options.grantType === 'authorization_code') {
            // Enable refresh tokens for this specific case
            return {
              newProps: { ...options.props, specialUser: true },
              refreshTokenTTL: 7200, // Enable with 2 hour TTL
            };
          }
          return {};
        },
      });

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithCallback.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Should have both access token AND refresh token (callback enabled it)
      expect(tokens.access_token).toBeDefined();
      expect(tokens.expires_in).toBe(3600);
      expect(tokens.refresh_token).toBeDefined(); // Callback override worked!

      // Verify the grant has the correct TTL
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      expect(grant.expiresAt).toBeDefined();
      const now = Math.floor(Date.now() / 1000);
      expect(grant.expiresAt).toBeGreaterThan(now);
      expect(grant.expiresAt).toBeLessThanOrEqual(now + 7200);

      // Verify props were updated
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });
      const apiResponse = await providerWithCallback.fetch(apiRequest, mockEnv, mockCtx);
      const apiData = await apiResponse.json<any>();
      expect(apiData.user.specialUser).toBe(true);
    });

    it('should set refresh token expiration when global TTL is configured', async () => {
      // Create provider with refresh token TTL
      const providerWithTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200, // 2 hours
      });

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithTTL.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithTTL.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Check that the grant has the refresh token expiration set
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });

      expect(grant.expiresAt).toBeDefined();
      const now = Math.floor(Date.now() / 1000);
      expect(grant.expiresAt).toBeGreaterThan(now);
      expect(grant.expiresAt).toBeLessThanOrEqual(now + 7200);
    });

    it('should reject expired refresh tokens', async () => {
      // Create provider with very short refresh token TTL
      const providerWithShortTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 60, // KV's minimum storable lifetime
      });

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithShortTTL.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithShortTTL.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      const refreshToken = tokens.refresh_token;

      // Past the grant's expiry. (The 30-seconds-left case is covered by the near-expiry test below.)
      const realNow = Date.now();
      vi.spyOn(Date, 'now').mockReturnValue(realNow + 61_000);

      // Try to use the expired refresh token
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', refreshToken);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithShortTTL.fetch(refreshRequest, mockEnv, mockCtx);

      expect(refreshResponse.status).toBe(400);
      const error = await refreshResponse.json<any>();
      // KV evicts the grant record at its expiry, as the mock does here: the refresh is refused either
      // as expired or as an unknown grant, and both are invalid_grant.
      expect(error.error).toBe('invalid_grant');
    });

    it('should reject a refresh when the grant has less than 60s remaining instead of throwing a KV 400', async () => {
      // Regression test for https://github.com/cloudflare/workers-oauth-provider/issues/233
      // Cloudflare KV rejects absolute expirations less than 60s in the future. A refresh
      // arriving in the final <60s of a grant's life used to pass the expiry check and then
      // crash with an uncaught "KV PUT failed: 400 Invalid expiration" when re-saving the
      // rotated grant. It should instead be treated as an expired refresh token.
      const providerWithTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200,
      });

      // Get an auth code and exchange it for tokens
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      const authResponse = await providerWithTTL.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokens = await (await providerWithTTL.fetch(tokenRequest, mockEnv, mockCtx)).json<any>();
      const refreshToken = tokens.refresh_token;

      // Move the grant's expiration into the final <60s window. Write it back without a KV
      // expiration so the record itself persists and the refresh handler's expiry check runs.
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grantData = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      grantData.expiresAt = Math.floor(Date.now() / 1000) + 30;
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grantData));

      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', refreshToken);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);
      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithTTL.fetch(refreshRequest, mockEnv, mockCtx);

      // Should be a clean invalid_grant, not a 500 from the KV PUT failure
      expect(refreshResponse.status).toBe(400);
      const error = await refreshResponse.json<any>();
      expect(error.error).toBe('invalid_grant');
      expect(error.error_description).toBe('Refresh token has expired');
    });

    it('should reject (not crash) when a slow tokenExchangeCallback pushes the grant under 60s remaining', async () => {
      // Companion to the near-expiry regression test: the expiry check runs before the
      // tokenExchangeCallback, but the access token (and grant) are written after it. A
      // slow callback (e.g. an upstream network refresh) can drop the grant under KV's
      // 60s minimum while the callback runs, which would otherwise produce a KV 400 on
      // the write. It should resolve to a clean invalid_grant instead.
      const providerWithSlowCallback = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200,
        tokenExchangeCallback: async (options) => {
          if (options.grantType === 'refresh_token') {
            // Simulate a slow upstream refresh that elapses real time.
            await new Promise((resolve) => setTimeout(resolve, 2000));
          }
          return {};
        },
      });

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      const authResponse = await providerWithSlowCallback.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokens = await (await providerWithSlowCallback.fetch(tokenRequest, mockEnv, mockCtx)).json<any>();
      const refreshToken = tokens.refresh_token;

      // Place the grant just past the 60s threshold so it passes the pre-callback check,
      // then the 2s callback pushes it under 60s before the writes happen.
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grantData = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      grantData.expiresAt = Math.floor(Date.now() / 1000) + 61;
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grantData));

      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', refreshToken);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);
      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithSlowCallback.fetch(refreshRequest, mockEnv, mockCtx);

      // Either the pre- or post-callback check may fire depending on timing; both must
      // produce a clean 400 invalid_grant rather than a 500 from a rejected KV write.
      expect(refreshResponse.status).toBe(400);
      const error = await refreshResponse.json<any>();
      expect(error.error).toBe('invalid_grant');
      expect(error.error_description).toBe('Refresh token has expired');
    });

    it('should reject (not crash) when a callback sets accessTokenTTL below 60s on the authorization_code grant', async () => {
      const providerWithTinyTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        tokenExchangeCallback: async (options) => {
          if (options.grantType === 'authorization_code') {
            return { accessTokenTTL: 30 }; // below KV's 60s minimum
          }
          return {};
        },
      });

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      const authResponse = await providerWithTinyTTL.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithTinyTTL.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(400);
      const error = await tokenResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Requested token lifetime must be at least 60 seconds');
    });

    it('should reject (not crash) when a callback sets accessTokenTTL below 60s on the refresh_token grant', async () => {
      const providerWithTinyTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200,
        tokenExchangeCallback: async (options) => {
          // Only shorten on refresh, so the initial code exchange succeeds.
          if (options.grantType === 'refresh_token') {
            return { accessTokenTTL: 30 }; // below KV's 60s minimum
          }
          return {};
        },
      });

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      const authResponse = await providerWithTinyTTL.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokens = await (await providerWithTinyTTL.fetch(tokenRequest, mockEnv, mockCtx)).json<any>();

      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);
      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithTinyTTL.fetch(refreshRequest, mockEnv, mockCtx);

      expect(refreshResponse.status).toBe(400);
      const error = await refreshResponse.json<any>();
      expect(error.error).toBe('invalid_request');
      expect(error.error_description).toBe('Requested token lifetime must be at least 60 seconds');
    });

    it('should allow overriding refresh token TTL via callback', async () => {
      // Create provider with callback that sets custom TTL
      const providerWithCallback = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 86400, // Default: 24 hours
        tokenExchangeCallback: async (options) => {
          if (options.grantType === 'authorization_code') {
            // Set shorter TTL for authorization code exchange
            return { refreshTokenTTL: 3600 }; // 1 hour
          }
          return {};
        },
      });

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithCallback.fetch(tokenRequest, mockEnv, mockCtx);
      await tokenResponse.json<any>();

      // Check that the grant has the custom TTL
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grant = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });

      expect(grant.expiresAt).toBeDefined();
      const now = Math.floor(Date.now() / 1000);
      // Should be approximately 1 hour, not 24 hours
      expect(grant.expiresAt).toBeLessThanOrEqual(now + 3600);
      expect(grant.expiresAt).toBeGreaterThan(now + 3500); // Allow some margin
    });

    it('should preserve refresh token expiration during token rotation', async () => {
      // Create provider with refresh token TTL
      const providerWithTTL = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200, // 2 hours
      });

      // Get initial tokens
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithTTL.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithTTL.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Get the original expiration time
      const grantEntries1 = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries1.keys[0].name;
      const grant1 = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      const originalExpiration = grant1.expiresAt;

      // Do a refresh without specifying new TTL
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithTTL.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);

      // Check that expiration is preserved
      const grant2 = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      expect(grant2.expiresAt).toBe(originalExpiration);
    });

    it("ignores a callback's refreshTokenTTL on refresh: the grant keeps its expiry", async () => {
      // Create provider with callback that tries to change TTL during refresh
      const providerWithBadCallback = new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200,
        tokenExchangeCallback: async (options) => {
          if (options.grantType === 'refresh_token') {
            // This should cause an error
            return { refreshTokenTTL: 3600 };
          }
          return {};
        },
      });

      // Get initial tokens through the full flow
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithBadCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      const tokenParams = new URLSearchParams();
      tokenParams.append('grant_type', 'authorization_code');
      tokenParams.append('code', code);
      tokenParams.append('redirect_uri', redirectUri);
      tokenParams.append('client_id', clientId);
      tokenParams.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        tokenParams.toString()
      );

      const tokenResponse = await providerWithBadCallback.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      expect(tokens.refresh_token).toBeDefined();

      const [grantKey] = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys.map((key) => key.name);
      const { expiresAt } = (await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as { expiresAt?: number };

      // A callback shared between grant types returns refreshTokenTTL on refresh too. Rejecting it would
      // fail the refresh after the callback's side effects, such as rotating an upstream refresh token.
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await providerWithBadCallback.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);
      expect(((await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' })) as { expiresAt?: number }).expiresAt).toBe(
        expiresAt
      );
    });
  });

  describe('Sliding refresh token expiry (refreshTokenIdleTTL)', () => {
    const REDIRECT_URI = 'https://client.example.com/callback';
    const ONE_WEEK = 7 * 24 * 60 * 60;
    let clientId: string;
    let clientSecret: string;

    beforeEach(async () => {
      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'client_secret_post' })
        ),
        mockEnv,
        mockCtx
      );
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    });

    function makeProvider(overrides: Partial<OAuthProviderOptions<TestEnv>> = {}) {
      return new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: 7200,
        ...overrides,
      });
    }

    async function tokenRequest(provider: OAuthProvider<TestEnv>, params: Record<string, string>) {
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({ client_id: clientId, client_secret: clientSecret, ...params }).toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function issueTokens(provider: OAuthProvider<TestEnv>) {
      const authResponse = await provider.fetch(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=read%20write&state=s`
        ),
        mockEnv,
        mockCtx
      );
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;
      return tokenRequest(provider, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI });
    }

    async function refresh(provider: OAuthProvider<TestEnv>, refreshToken: string) {
      return tokenRequest(provider, { grant_type: 'refresh_token', refresh_token: refreshToken });
    }

    async function grantKey(): Promise<string> {
      const { keys } = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(keys).toHaveLength(1);
      return keys[0].name;
    }

    async function readGrant(): Promise<any> {
      return mockEnv.OAUTH_KV.get(await grantKey(), { type: 'json' });
    }

    const nowSeconds = () => Math.floor(Date.now() / 1000);

    it('moves the grant expiry to refreshTokenIdleTTL after every successful refresh', async () => {
      const provider = makeProvider({ refreshTokenIdleTTL: ONE_WEEK });
      const tokens = await (await issueTokens(provider)).json<any>();
      // A new grant still gets the fixed refreshTokenTTL.
      expect((await readGrant()).expiresAt).toBeLessThanOrEqual(nowSeconds() + 7200);

      const first = await refresh(provider, tokens.refresh_token);
      expect(first.status).toBe(200);
      const afterFirst = (await readGrant()).expiresAt;
      expect(afterFirst).toBeGreaterThanOrEqual(nowSeconds() + ONE_WEEK - 5);
      expect(afterFirst).toBeLessThanOrEqual(nowSeconds() + ONE_WEEK);

      // The KV expiration moved with it: the record outlives its original two hours.
      mockEnv.OAUTH_KV.advanceTime(7200 * 1000 + 1000);
      expect(await readGrant()).not.toBeNull();

      const second = await refresh(provider, (await first.json<any>()).refresh_token);
      expect(second.status).toBe(200);
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(afterFirst);
    });

    it('lets the callback set the idle lifetime for one refresh, and falls back to the option otherwise', async () => {
      let idleTTL: number | undefined = 3600;
      const provider = makeProvider({
        refreshTokenIdleTTL: ONE_WEEK,
        tokenExchangeCallback: ({ grantType }) =>
          grantType === 'refresh_token' && idleTTL !== undefined ? { refreshTokenIdleTTL: idleTTL } : undefined,
      });
      const tokens = await (await issueTokens(provider)).json<any>();

      // The callback sets, rather than extends: an hour from now is shorter than the week the option would give.
      const first = await refresh(provider, tokens.refresh_token);
      expect(first.status).toBe(200);
      expect((await readGrant()).expiresAt).toBeLessThanOrEqual(nowSeconds() + 3600);

      idleTTL = undefined;
      const second = await refresh(provider, (await first.json<any>()).refresh_token);
      expect(second.status).toBe(200);
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(nowSeconds() + ONE_WEEK - 5);
    });

    it('extends from the callback alone, without the provider option', async () => {
      const provider = makeProvider({
        tokenExchangeCallback: ({ grantType }) =>
          grantType === 'refresh_token' ? { refreshTokenIdleTTL: ONE_WEEK } : undefined,
      });
      const tokens = await (await issueTokens(provider)).json<any>();
      expect((await refresh(provider, tokens.refresh_token)).status).toBe(200);
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(nowSeconds() + ONE_WEEK - 5);
    });

    it('leaves the expiry alone when the callback throws', async () => {
      const provider = makeProvider({
        refreshTokenIdleTTL: ONE_WEEK,
        tokenExchangeCallback: ({ grantType }) => {
          if (grantType === 'refresh_token') {
            throw new OAuthError('temporarily_unavailable', {
              description: 'upstream refresh failed',
              statusCode: 503,
            });
          }
          return undefined;
        },
      });
      const tokens = await (await issueTokens(provider)).json<any>();
      const before = (await readGrant()).expiresAt;

      const response = await refresh(provider, tokens.refresh_token);
      expect(response.status).toBe(503);
      expect((await readGrant()).expiresAt).toBe(before);
    });

    it('does not revive a grant that has already expired', async () => {
      const provider = makeProvider({ refreshTokenIdleTTL: ONE_WEEK });
      const tokens = await (await issueTokens(provider)).json<any>();
      const key = await grantKey();
      const grant = await readGrant();
      grant.expiresAt = nowSeconds() + 30;
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant), { expiration: nowSeconds() + 120 });

      const response = await refresh(provider, tokens.refresh_token);
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({
        error: 'invalid_grant',
        error_description: 'Refresh token has expired',
      });
      expect((await readGrant()).expiresAt).toBe(grant.expiresAt);
    });

    it('does not revive a grant that expires while the callback is running', async () => {
      const realNow = Date.now;
      let skewMs = 0;
      const clock = vi.spyOn(Date, 'now').mockImplementation(() => realNow() + skewMs);
      try {
        const provider = makeProvider({
          refreshTokenIdleTTL: ONE_WEEK,
          tokenExchangeCallback: ({ grantType }) => {
            // A slow upstream: by the time it answers, the two-hour grant has expired.
            if (grantType === 'refresh_token') skewMs = 7200 * 1000 + 1000;
            return undefined;
          },
        });
        const tokens = await (await issueTokens(provider)).json<any>();
        const response = await refresh(provider, tokens.refresh_token);
        expect(response.status).toBe(400);
        expect(await response.json<any>()).toMatchObject({ error: 'invalid_grant' });
      } finally {
        clock.mockRestore();
      }
    });

    it('extends on a retry with the previous refresh token', async () => {
      const provider = makeProvider({ refreshTokenIdleTTL: ONE_WEEK });
      const tokens = await (await issueTokens(provider)).json<any>();
      expect((await refresh(provider, tokens.refresh_token)).status).toBe(200);
      const afterFirst = (await readGrant()).expiresAt;

      // The client lost the response and retries with the token it still holds.
      const retry = await refresh(provider, tokens.refresh_token);
      expect(retry.status).toBe(200);
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(afterFirst);
    });

    it('issues an access token that outlives the expiry being replaced', async () => {
      const provider = makeProvider({ refreshTokenIdleTTL: ONE_WEEK });
      const tokens = await (await issueTokens(provider)).json<any>();
      const key = await grantKey();
      const grant = await readGrant();
      grant.expiresAt = nowSeconds() + 120;
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant), { expiration: grant.expiresAt });

      const response = await refresh(provider, tokens.refresh_token);
      expect(response.status).toBe(200);
      // Without the slide, the access token would have been clamped to the two minutes left.
      expect((await response.json<any>()).expires_in).toBe(3600);
    });

    it('gives a never-expiring grant an idle expiry once it is refreshed', async () => {
      const provider = makeProvider({ refreshTokenTTL: undefined, refreshTokenIdleTTL: ONE_WEEK });
      const tokens = await (await issueTokens(provider)).json<any>();
      expect((await readGrant()).expiresAt).toBeUndefined();

      expect((await refresh(provider, tokens.refresh_token)).status).toBe(200);
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(nowSeconds() + ONE_WEEK - 5);
    });

    it.each([30, 1.5, -1, Number.NaN])('rejects a callback refreshTokenIdleTTL of %s', async (bad) => {
      const provider = makeProvider({
        tokenExchangeCallback: ({ grantType }) =>
          grantType === 'refresh_token' ? { refreshTokenIdleTTL: bad as number } : undefined,
      });
      const tokens = await (await issueTokens(provider)).json<any>();
      const before = (await readGrant()).expiresAt;

      const response = await refresh(provider, tokens.refresh_token);
      expect(response.status).toBe(400);
      expect(await response.json<any>()).toMatchObject({
        error: 'invalid_request',
        error_description: 'refreshTokenIdleTTL must be an integer of at least 60 seconds',
      });
      expect((await readGrant()).expiresAt).toBe(before);
    });

    it('lets one callback return both lifetimes for every grant type: each applies where it belongs', async () => {
      // A proxy's callback returns what its upstream said, whatever the grant type. refreshTokenTTL sets a
      // new grant's lifetime, refreshTokenIdleTTL a refresh's; neither fails the other grant types.
      const provider = makeProvider({
        allowTokenExchangeGrant: true,
        tokenExchangeCallback: () => ({ refreshTokenTTL: 2 * ONE_WEEK, refreshTokenIdleTTL: ONE_WEEK }),
      });
      // Registered grant types are enforced, so this client must opt into token exchange.
      const registration = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: [REDIRECT_URI],
            token_endpoint_auth_method: 'client_secret_post',
            grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
          })
        ),
        mockEnv,
        mockCtx
      );
      ({ client_id: clientId, client_secret: clientSecret } = await registration.json<any>());

      const issued = await issueTokens(provider);
      expect(issued.status).toBe(200);
      const tokens = await issued.json<any>();
      expect((await readGrant()).expiresAt).toBeGreaterThanOrEqual(nowSeconds() + 2 * ONE_WEEK - 5);

      const refreshed = await refresh(provider, tokens.refresh_token);
      expect(refreshed.status).toBe(200);
      const grantExpiry = (await readGrant()).expiresAt;
      expect(grantExpiry).toBeLessThanOrEqual(nowSeconds() + ONE_WEEK + 5);

      const exchanged = await tokenRequest(provider, {
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: (await refreshed.json<any>()).access_token,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      });
      expect(exchanged.status).toBe(200);
      expect((await readGrant()).expiresAt).toBe(grantExpiry);
    });

    it('keeps the provider lifetime when the callback returns refreshTokenTTL: undefined', async () => {
      // `refreshTokenTTL: upstream.refresh_expires_in` against an upstream that omits the field.
      const provider = makeProvider({ tokenExchangeCallback: () => ({ refreshTokenTTL: undefined }) });
      expect((await issueTokens(provider)).status).toBe(200);
      const { expiresAt } = await readGrant();
      expect(expiresAt).toBeGreaterThanOrEqual(nowSeconds() + 7200 - 5);
      expect(expiresAt).toBeLessThanOrEqual(nowSeconds() + 7200 + 5);
    });

    it.each([30, 1.5, -1, Number.NaN, '3600'])(
      'rejects a callback refreshTokenTTL of %s at code exchange',
      async (bad) => {
        const provider = makeProvider({ tokenExchangeCallback: () => ({ refreshTokenTTL: bad as number }) });
        const response = await issueTokens(provider);
        expect(response.status).toBe(400);
        expect(await response.json<any>()).toMatchObject({
          error: 'invalid_request',
          error_description: 'refreshTokenTTL must be 0 (no refresh token) or an integer of at least 60 seconds',
        });
      }
    );

    it.each([30, 1.5, -1, Number.NaN])('rejects a refreshTokenTTL option of %s at construction', (bad) => {
      expect(() => makeProvider({ refreshTokenTTL: bad })).toThrow(
        "refreshTokenTTL must be 0 (no refresh tokens), undefined (no expiry), or an integer of at least 60 seconds (Cloudflare KV's minimum expiration window)."
      );
    });

    it.each([0, 30, 1.5, -1])('rejects a clientRegistrationTTL option of %s at construction', (bad) => {
      expect(() => makeProvider({ clientRegistrationTTL: bad })).toThrow(
        "clientRegistrationTTL must be undefined (no expiry) or an integer of at least 60 seconds (Cloudflare KV's minimum expiration window)."
      );
    });

    it.each([0, 60, undefined])('accepts a refreshTokenTTL option of %s', (good) => {
      expect(() => makeProvider({ refreshTokenTTL: good })).not.toThrow();
    });

    it.each([0, 30, 1.5, -1])('rejects a refreshTokenIdleTTL option of %s at construction', (bad) => {
      expect(() => makeProvider({ refreshTokenIdleTTL: bad })).toThrow(
        "refreshTokenIdleTTL must be an integer of at least 60 seconds (Cloudflare KV's minimum expiration window)."
      );
    });
  });

  describe('Token Validation and API Access', () => {
    let accessToken: string;

    // Helper to get through authorization and token exchange to get an access token
    async function getAccessToken() {
      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const clientId = client.client_id;
      const clientSecret = client.client_secret;
      const redirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      accessToken = tokens.access_token;
    }

    beforeEach(async () => {
      await getAccessToken();
    });

    it.each([
      ['no authorization header', undefined],
      ['an unsupported authorization scheme', 'Basic dXNlcjpwYXNz'],
    ])('should challenge API requests with %s without OAuth error details', async (_label, authorization) => {
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        ...(authorization ? { Authorization: authorization } : {}),
      });

      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      expect(apiResponse.headers.get('Cache-Control')).toBe('no-store');
      expect(await apiResponse.text()).toBe('');
    });

    it('should include resource_metadata without an error code when credentials are absent', async () => {
      const apiRequest = createMockRequest('https://example.com/api/test');

      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);

      const wwwAuth = apiResponse.headers.get('WWW-Authenticate');
      expect(wwwAuth).toBe(
        'Bearer realm="OAuth", resource_metadata="https://example.com/.well-known/oauth-protected-resource"'
      );
    });

    it('should include correct resource_metadata for root API path', async () => {
      const rootApiProvider = new OAuthProvider({
        apiRoute: ['/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read'],
      });

      const apiRequest = createMockRequest('https://example.com/');
      const apiResponse = await rootApiProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      const wwwAuth = apiResponse.headers.get('WWW-Authenticate');
      expect(wwwAuth).toContain('resource_metadata="https://example.com/.well-known/oauth-protected-resource"');
    });

    it('advertises the canonical resource_metadata on nested API paths', async () => {
      const apiRequest = createMockRequest('https://example.com/api/v1/deeply/nested/resource');
      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      const wwwAuth = apiResponse.headers.get('WWW-Authenticate');
      expect(wwwAuth).toContain('resource_metadata="https://example.com/.well-known/oauth-protected-resource"');
    });

    it('serves discovery documents to HEAD and tolerates a query on the authorization server metadata URL', async () => {
      const head = await oauthProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server', 'HEAD'),
        mockEnv,
        mockCtx
      );
      expect(head.status).toBe(200);
      expect(await head.text()).toBe('');

      const cacheBusted = await oauthProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server?v=2'),
        mockEnv,
        mockCtx
      );
      expect(cacheBusted.status).toBe(200);
      await expect(cacheBusted.json()).resolves.toMatchObject({ issuer: 'https://example.com' });

      const put = await oauthProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-protected-resource', 'PUT'),
        mockEnv,
        mockCtx
      );
      expect(put.status).toBe(405);
      expect(put.headers.get('Allow')).toBe('GET, HEAD, OPTIONS');

      const preflight = await oauthProvider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-protected-resource/not-canonical', 'OPTIONS', {
          Origin: 'https://client.example.com',
        }),
        mockEnv,
        mockCtx
      );
      expect(preflight.status).toBe(204);
    });

    it('rejects a leftover resourceMatchOriginOnly option and an API route the resource does not cover', () => {
      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/mcp'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
            ...({ resourceMatchOriginOnly: true } as object),
          })
      ).toThrow('resourceMatchOriginOnly was removed in 1.0');

      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/api'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
          })
      ).toThrow('API route /api is not covered by resourceMetadata.resource https://mcp.example.com/mcp');

      expect(
        () =>
          new OAuthProvider({
            apiRoute: ['/mcp', '/mcp/tools/'],
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
          })
      ).not.toThrow();
    });

    it('rejects an absolute API route on another origin than its resource at construction', () => {
      // A token bound to https://example.com can never validate at api.example.com, so the
      // route would be a permanently unauthorized zone.
      expect(
        () =>
          new OAuthProvider({
            apiRoute: 'https://api.example.com/',
            apiHandler: TestApiHandler,
            defaultHandler: testDefaultHandler,
            authorizeEndpoint: '/authorize',
            tokenEndpoint: '/oauth/token',
            resourceMetadata: { resource: 'https://example.com' },
          })
      ).toThrow(
        "API route https://api.example.com/ is not covered by resourceMetadata.resource https://example.com. An absolute protected route must be on the resource's origin."
      );
    });

    it('accepts an absolute API route on the resource origin', async () => {
      // The default oauthProvider has apiRoute: ['/api/', 'https://example.com/v2/']
      const apiRequest = createMockRequest('https://example.com/v2/data');
      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      expect(apiResponse.headers.get('WWW-Authenticate')).toContain('resource_metadata=');
    });

    it.each([
      ['https://resource.example.com', 'https://resource.example.com/.well-known/oauth-protected-resource'],
      ['https://resource.example.com/', 'https://resource.example.com/.well-known/oauth-protected-resource'],
      [
        'https://resource.example.com/?tenant=a',
        'https://resource.example.com/.well-known/oauth-protected-resource?tenant=a',
      ],
      ['https://resource.example.com/mcp', 'https://resource.example.com/.well-known/oauth-protected-resource/mcp'],
      [
        'https://resource.example.com/mcp?tenant=a',
        'https://resource.example.com/.well-known/oauth-protected-resource/mcp?tenant=a',
      ],
    ])('builds a discoverable metadata URL for canonical resource %s', async (resource, metadataUrl) => {
      const provider = new OAuthProvider({
        apiRoute: [new URL(resource).pathname],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource },
      });
      const challenge = await provider.fetch(createMockRequest(resource), mockEnv, mockCtx);

      expect(challenge.headers.get('WWW-Authenticate')).toContain(`resource_metadata="${metadataUrl}"`);
      const metadata = await provider.fetch(createMockRequest(metadataUrl), mockEnv, mockCtx);
      await expect(metadata.json()).resolves.toMatchObject({ resource });
    });

    it('should include correct resource_metadata with trailing slash path', async () => {
      const apiRequest = createMockRequest('https://example.com/api/');
      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      const wwwAuth = apiResponse.headers.get('WWW-Authenticate');
      expect(wwwAuth).toContain('resource_metadata="https://example.com/.well-known/oauth-protected-resource"');
    });

    it('should reject API requests with an invalid token', async () => {
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer invalid-token',
      });

      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);

      const error = await apiResponse.json<any>();
      expect(error.error).toBe('invalid_token');
    });

    it('should accept valid token and pass props to API handler', async () => {
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${accessToken}`,
      });

      const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(200);

      const data = await apiResponse.json<any>();
      expect(data.success).toBe(true);
      expect(data.user).toEqual({ userId: 'test-user-123', username: 'TestUser' });
    });

    it('sets ctx.auth from its own token record and lets the handler answer insufficient_scope', async () => {
      // The provider is stateless (options + env), so a second instance over the same KV and options
      // validates the token the suite's instance issued; only the handler differs.
      const seen: OAuthResourceAuth[] = [];
      const provider = new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: {
          fetch(request: Request, _env: TestEnv, ctx: ExecutionContext) {
            // OAuthProvider types its handlers with the platform context; the field is there at runtime.
            const { auth } = ctx as OAuthResourceContext<unknown>;
            seen.push(auth);
            if (request.method === 'DELETE' && !auth.scope.includes('admin')) {
              return insufficientScope(auth, ['admin']);
            }
            return new Response('ok');
          },
        },
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        accessTokenTTL: 3600,
      });
      const [, grantId] = accessToken.split(':');
      const headers = { Authorization: `Bearer ${accessToken}` };

      const ok = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', headers),
        mockEnv,
        mockCtx
      );
      expect(ok.status).toBe(200);
      expect(seen[0]).toEqual({
        token: accessToken,
        audience: 'https://example.com',
        expiresAt: expect.any(Number),
        scope: ['read', 'write'],
        userId: 'test-user-123',
        clientId: expect.any(String),
      });
      expect(mockEnv.OAUTH_KV.get(`grant:test-user-123:${grantId}`)).resolves.toBeTruthy();

      // The same metadata URL the provider's own 401 advertises, so clients re-authorize against one document.
      const challenge = await provider.fetch(createMockRequest('https://example.com/api/test'), mockEnv, mockCtx);
      const forbidden = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'DELETE', headers),
        mockEnv,
        mockCtx
      );
      expect(forbidden.status).toBe(403);
      expect(forbidden.headers.get('WWW-Authenticate')).toBe(
        'Bearer realm="OAuth", error="insufficient_scope", scope="admin", resource_metadata="https://example.com/.well-known/oauth-protected-resource"'
      );
      expect(challenge.headers.get('WWW-Authenticate')).toContain(
        'resource_metadata="https://example.com/.well-known/oauth-protected-resource"'
      );
    });
  });

  describe('Canonical audience validation (RFC 7519 Section 4.1.3)', () => {
    function createExternalProvider(resource: string) {
      return new OAuthProvider({
        // The protected route is the canonical path itself; a broader route would be
        // rejected at construction because its other paths could never validate a token.
        apiRoute: [new URL(resource).pathname],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource },
        resolveExternalToken: async ({ token }) =>
          token === 'external-token' ? { props: { userId: 'external-user' }, audience: resource } : null,
      });
    }

    function externalRequest(url: string): Request {
      return createMockRequest(url, 'GET', { Authorization: 'Bearer external-token' });
    }

    it('accepts the canonical audience at its exact path and path-boundary descendants', async () => {
      const provider = createExternalProvider('https://example.com/api/parent');

      expect((await provider.fetch(externalRequest('https://example.com/api/parent'), mockEnv, mockCtx)).status).toBe(
        200
      );
      expect(
        (await provider.fetch(externalRequest('https://example.com/api/parent/child'), mockEnv, mockCtx)).status
      ).toBe(200);
      expect((await provider.fetch(externalRequest('https://example.com/api/parent/'), mockEnv, mockCtx)).status).toBe(
        200
      );
    });

    it('gives handlers ctx.auth for an external token with what the resolver vouched for: the audience', async () => {
      let auth: OAuthResourceAuth | undefined;
      const provider = new OAuthProvider<TestEnv>({
        apiRoute: ['/api/parent'],
        apiHandler: {
          fetch(_request: Request, _env: TestEnv, ctx: ExecutionContext) {
            auth = (ctx as OAuthResourceContext<unknown>).auth;
            return new Response('ok');
          },
        },
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource: 'https://example.com/api/parent' },
        resolveExternalToken: async ({ token }) =>
          token === 'external-token'
            ? { props: { userId: 'external-user' }, audience: 'https://example.com/api/parent' }
            : null,
      });

      expect((await provider.fetch(externalRequest('https://example.com/api/parent'), mockEnv, mockCtx)).status).toBe(
        200
      );
      expect(auth).toEqual({ token: 'external-token', audience: 'https://example.com/api/parent', scope: [] });
    });

    it('treats a trailing-slash canonical path as the descendant boundary', async () => {
      const provider = createExternalProvider('https://example.com/api/parent/');

      expect(
        (await provider.fetch(externalRequest('https://example.com/api/parent/child'), mockEnv, mockCtx)).status
      ).toBe(200);
      expect((await provider.fetch(externalRequest('https://example.com/api/parent'), mockEnv, mockCtx)).status).toBe(
        401
      );
    });

    it('leaves sibling paths and non-boundary string prefixes outside the protected route', async () => {
      const provider = createExternalProvider('https://example.com/api/parent');

      // Dispatch and audience validation agree: a path the canonical resource does not
      // cover is not a protected route at all, so it reaches the default handler instead
      // of becoming a permanently unauthorized zone.
      const sibling = await provider.fetch(externalRequest('https://example.com/api/sibling'), mockEnv, mockCtx);
      expect(await sibling.text()).toBe('Default handler');
      const prefix = await provider.fetch(externalRequest('https://example.com/api/parentish'), mockEnv, mockCtx);
      expect(await prefix.text()).toBe('Default handler');
    });

    it('preserves a query component that is part of the canonical audience', async () => {
      const provider = createExternalProvider('https://example.com/api/test?tenant=one');

      expect(
        (await provider.fetch(externalRequest('https://example.com/api/test?tenant=one'), mockEnv, mockCtx)).status
      ).toBe(200);
      expect((await provider.fetch(externalRequest('https://example.com/api/test'), mockEnv, mockCtx)).status).toBe(
        401
      );
      expect(
        (await provider.fetch(externalRequest('https://example.com/api/test?tenant=two'), mockEnv, mockCtx)).status
      ).toBe(401);
    });
  });

  describe('Required canonical resource policy', () => {
    const configuredResource = 'https://example.com/api';
    const redirectUri = 'https://client.example.com/callback';

    function createProvider(overrides: Partial<OAuthProviderOptions<TestEnv>> = {}) {
      return new OAuthProvider<TestEnv>({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        resourceMetadata: { resource: configuredResource },
        ...overrides,
      });
    }

    async function registerClient(provider: OAuthProvider<TestEnv>) {
      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: [redirectUri],
            client_name: 'Resource Policy Client',
            token_endpoint_auth_method: 'client_secret_post',
          })
        ),
        mockEnv,
        mockCtx
      );
      return response.json<any>();
    }

    async function authorize(
      provider: OAuthProvider<TestEnv>,
      clientId: string,
      resources?: string[]
    ): Promise<Response> {
      const url = new URL('https://example.com/authorize');
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('client_id', clientId);
      url.searchParams.set('redirect_uri', redirectUri);
      url.searchParams.set('state', 'resource-policy-state');
      resources?.forEach((resource) => url.searchParams.append('resource', resource));
      return provider.fetch(createMockRequest(url.toString()), mockEnv, mockCtx);
    }

    async function exchangeCode(
      provider: OAuthProvider<TestEnv>,
      client: any,
      code: string,
      resource?: string | string[]
    ): Promise<Response> {
      const params = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: client.client_id,
        client_secret: client.client_secret,
      });
      if (resource !== undefined) {
        const resources = Array.isArray(resource) ? resource : [resource];
        resources.forEach((value) => params.append('resource', value));
      }
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function refresh(
      provider: OAuthProvider<TestEnv>,
      client: any,
      refreshToken: string,
      resource?: string | string[]
    ): Promise<Response> {
      const params = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: client.client_id,
        client_secret: client.client_secret,
      });
      if (resource !== undefined) {
        const resources = Array.isArray(resource) ? resource : [resource];
        resources.forEach((value) => params.append('resource', value));
      }
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function getOnlyGrant(): Promise<{ key: string; grant: Grant }> {
      const keys = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys;
      expect(keys).toHaveLength(1);
      const key = keys[0].name;
      const grant = (await mockEnv.OAUTH_KV.get(key, { type: 'json' })) as Grant | null;
      expect(grant).not.toBeNull();
      return { key, grant: grant! };
    }

    async function rewriteAsV082MissingResourceGrant(): Promise<{ key: string; grant: Grant }> {
      const { key, grant } = await getOnlyGrant();
      delete grant.resource;
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));
      return { key, grant };
    }

    async function issueTokens(
      provider: OAuthProvider<TestEnv>,
      client: any,
      authorizationResources?: string[],
      codeResource?: string
    ): Promise<any> {
      const authorization = await authorize(provider, client.client_id, authorizationResources);
      const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;
      const response = await exchangeCode(provider, client, code, codeResource);
      expect(response.status).toBe(200);
      return response.json<any>();
    }

    it.each([
      ['000', false, false, false],
      ['001', false, false, true],
      ['010', false, true, false],
      ['011', false, true, true],
      ['100', true, false, false],
      ['101', true, false, true],
      ['110', true, true, false],
      ['111', true, true, true],
    ] as const)(
      'supports resource presence pattern %s across authorize, code exchange, and refresh',
      async (_pattern, authorizationSendsResource, codeExchangeSendsResource, refreshSendsResource) => {
        const provider = createProvider();
        const client = await registerClient(provider);
        const tokens = await issueTokens(
          provider,
          client,
          authorizationSendsResource ? [configuredResource] : undefined,
          codeExchangeSendsResource ? configuredResource : undefined
        );

        expect(tokens.resource).toBe(configuredResource);
        await expect(getOnlyGrant()).resolves.toMatchObject({
          grant: { resource: configuredResource },
        });

        const refreshed = await refresh(
          provider,
          client,
          tokens.refresh_token,
          refreshSendsResource ? configuredResource : undefined
        );
        expect(refreshed.status).toBe(200);
        await expect(refreshed.json()).resolves.toMatchObject({ resource: configuredResource });
      }
    );

    it('accepts only ASCII case differences in scheme and host and returns the configured spelling', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const caseVariant = 'HTTPS://EXAMPLE.COM/api';
      const tokens = await issueTokens(provider, client, [caseVariant], caseVariant);
      const refreshed = await refresh(provider, client, tokens.refresh_token, caseVariant);

      expect(tokens.resource).toBe(configuredResource);
      expect(refreshed.status).toBe(200);
      await expect(refreshed.json()).resolves.toMatchObject({ resource: configuredResource });
    });

    it.each([
      ['path case', 'https://example.com/API'],
      ['trailing slash', 'https://example.com/api/'],
      ['path with a query', 'https://example.com/api/other?tenant=a'],
      ['explicit default port', 'https://example.com:443/api'],
      ['different port', 'https://example.com:8443/api'],
      ['different host', 'https://other.example.com/api'],
    ])('rejects a %s difference from the canonical resource', async (_label, resource) => {
      const provider = createProvider();
      const client = await registerClient(provider);

      await expect(authorize(provider, client.client_id, [resource])).rejects.toMatchObject({
        code: 'invalid_target',
      });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('accepts the resource URL with a query the resource does not constrain and returns the configured resource', async () => {
      // MCP clients send the URL they were configured with, e.g. /mcp?codemode=false. The
      // resource covers that URL, so the authorization server maps it to the resource.
      const provider = createProvider();
      const client = await registerClient(provider);
      const queryVariant = `${configuredResource}?mode=direct&format=json`;

      const tokens = await issueTokens(provider, client, [queryVariant], queryVariant);
      expect(tokens.resource).toBe(configuredResource);
      await expect(getOnlyGrant()).resolves.toMatchObject({ grant: { resource: configuredResource } });

      const refreshed = await refresh(provider, client, tokens.refresh_token, queryVariant);
      expect(refreshed.status).toBe(200);
      await expect(refreshed.json()).resolves.toMatchObject({ resource: configuredResource });

      const api = await provider.fetch(
        createMockRequest(`${configuredResource}/?mode=direct`, 'GET', {
          Authorization: `Bearer ${tokens.access_token}`,
        }),
        mockEnv,
        mockCtx
      );
      expect(api.status).toBe(200);
    });

    it('keeps a query-bearing configured resource specific', async () => {
      const scoped = 'https://example.com/api?tenant=a';
      const provider = createProvider({ resourceMetadata: { resource: scoped } });
      const client = await registerClient(provider);

      const tokens = await issueTokens(provider, client, [`${scoped}&mode=direct`]);
      expect(tokens.resource).toBe(scoped);

      for (const resource of ['https://example.com/api?tenant=b', 'https://example.com/api?mode=direct']) {
        await expect(authorize(provider, client.client_id, [resource])).rejects.toMatchObject({
          code: 'invalid_target',
        });
      }
    });

    it('rejects malformed, mismatched, and multi-valued authorization resources before storage', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);

      for (const resources of [
        [''],
        [configuredResource + '#'],
        ['https://other.example.com/api'],
        [configuredResource, 'https://other.example.com/api'],
      ]) {
        await expect(authorize(provider, client.client_id, resources)).rejects.toMatchObject({
          code: 'invalid_target',
        });
      }

      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(0);

      // RFC 8707 §2.1 lets the parameter repeat; identical repetitions name one resource.
      const repeated = await authorize(provider, client.client_id, [configuredResource, configuredResource]);
      expect(repeated.status).toBe(302);
      const grants = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys;
      expect(grants).toHaveLength(1);
      await expect(mockEnv.OAUTH_KV.get(grants[0].name, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it('rejects an invalid code-exchange resource without consuming the code', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const authorization = await authorize(provider, client.client_id);
      const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;

      for (const resource of ['', configuredResource + '#', 'https://other.example.com/api']) {
        const rejected = await exchangeCode(provider, client, code, resource);
        expect(rejected.status).toBe(400);
        await expect(rejected.json()).resolves.toMatchObject({ error: 'invalid_target' });
      }

      const twoResources = await exchangeCode(provider, client, code, [
        configuredResource,
        'https://other.example.com/api',
      ]);
      expect(twoResources.status).toBe(400);
      await expect(twoResources.json()).resolves.toMatchObject({ error: 'invalid_target' });

      // A repeated identical resource names that one resource (RFC 8707 §2.1).
      const retry = await exchangeCode(provider, client, code, [configuredResource, configuredResource]);
      expect(retry.status).toBe(200);
      await expect(retry.json()).resolves.toMatchObject({ resource: configuredResource });
    });

    it('rejects an invalid refresh resource before rotation or storage mutation', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key } = await getOnlyGrant();
      const grantBefore = await mockEnv.OAUTH_KV.get(key);
      const tokenCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys.length;

      for (const resource of ['', configuredResource + '#', 'https://other.example.com/api']) {
        const rejected = await refresh(provider, client, tokens.refresh_token, resource);
        expect(rejected.status).toBe(400);
        await expect(rejected.json()).resolves.toMatchObject({ error: 'invalid_target' });
        expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
        expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(tokenCountBefore);
      }
    });

    it.each([
      ['omitted', undefined, 200],
      ['explicit canonical', configuredResource, 200],
      ['explicit mismatch', 'https://other.example.com/api', 400],
    ] as const)(
      'handles an in-flight v0.8.2 missing-resource code grant with %s resource',
      async (_label, requestedResource, expectedStatus) => {
        const provider = createProvider();
        const client = await registerClient(provider);
        const authorization = await authorize(provider, client.client_id);
        const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;
        const { key } = await rewriteAsV082MissingResourceGrant();
        const grantBefore = await mockEnv.OAUTH_KV.get(key);
        const tokenCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys.length;

        const response = await exchangeCode(provider, client, code, requestedResource);
        expect(response.status).toBe(expectedStatus);

        if (expectedStatus === 200) {
          await expect(response.json()).resolves.toMatchObject({ resource: configuredResource });
          await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
            resource: configuredResource,
          });
        } else {
          await expect(response.json()).resolves.toMatchObject({ error: 'invalid_target' });
          expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
          expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(tokenCountBefore);

          const retry = await exchangeCode(provider, client, code);
          expect(retry.status).toBe(200);
          await expect(retry.json()).resolves.toMatchObject({ resource: configuredResource });
          await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
            resource: configuredResource,
          });
        }
      }
    );

    it.each([30, Number.NaN, Number.POSITIVE_INFINITY, 60.5])(
      'leaves a missing-resource code grant unchanged for invalid callback TTL %s and binds it on retry',
      async (invalidTtl) => {
        let useInvalidTtl = true;
        const provider = createProvider({
          tokenExchangeCallback: async () => ({ accessTokenTTL: useInvalidTtl ? invalidTtl : 3600 }),
        });
        const client = await registerClient(provider);
        const authorization = await authorize(provider, client.client_id);
        const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;
        const { key, grant } = await rewriteAsV082MissingResourceGrant();
        const grantBefore = await mockEnv.OAUTH_KV.get(key);
        const wrappedKeyBefore = grant.authCodeWrappedKey;

        const rejected = await exchangeCode(provider, client, code);
        expect(rejected.status).toBe(400);
        await expect(rejected.json()).resolves.toMatchObject({ error: 'invalid_request' });
        expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
        await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
          authCodeWrappedKey: wrappedKeyBefore,
        });

        useInvalidTtl = false;
        const retry = await exchangeCode(provider, client, code);
        expect(retry.status).toBe(200);
        await expect(retry.json()).resolves.toMatchObject({ resource: configuredResource });
        await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
          resource: configuredResource,
        });
      }
    );

    it('canonicalizes a v0.8.2 code grant that already stored the resource', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const authorization = await authorize(provider, client.client_id);
      const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;
      const { key, grant } = await getOnlyGrant();
      grant.resource = 'HTTPS://EXAMPLE.COM/api';
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const response = await exchangeCode(provider, client, code);
      expect(response.status).toBe(200);
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it.each([
      ['omitted', undefined, 200],
      ['explicit canonical', configuredResource, 200],
      ['explicit mismatch', 'https://other.example.com/api', 400],
    ] as const)(
      'handles a v0.8.2 missing-resource refresh with %s resource',
      async (_label, requestedResource, expectedStatus) => {
        const provider = createProvider();
        const client = await registerClient(provider);
        const tokens = await issueTokens(provider, client);
        const { key } = await rewriteAsV082MissingResourceGrant();
        const grantBefore = await mockEnv.OAUTH_KV.get(key);
        const tokenCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys.length;

        const response = await refresh(provider, client, tokens.refresh_token, requestedResource);
        expect(response.status).toBe(expectedStatus);

        if (expectedStatus === 200) {
          await expect(response.json()).resolves.toMatchObject({ resource: configuredResource });
          await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
            resource: configuredResource,
          });
        } else {
          await expect(response.json()).resolves.toMatchObject({ error: 'invalid_target' });
          expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
          expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(tokenCountBefore);
        }
      }
    );

    it('keeps an old unbound access token working at the sole resource while refresh binds the grant', async () => {
      const provider = createProvider({ allowTokenExchangeGrant: true });
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      delete grant.resource;
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const oldTokenKey = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
      const oldToken = (await mockEnv.OAUTH_KV.get(oldTokenKey, { type: 'json' })) as Token;
      delete oldToken.audience;
      await mockEnv.OAUTH_KV.put(oldTokenKey, JSON.stringify(oldToken));

      // The old token has no stored audience. It is treated as bound to the
      // sole resource, so exchange and API access keep working until it expires.
      for (const aud of [undefined, configuredResource]) {
        await expect(
          mockEnv.OAUTH_PROVIDER!.exchangeToken({ subjectToken: tokens.access_token, aud })
        ).resolves.toMatchObject({ resource: configuredResource });
        expect(((await mockEnv.OAUTH_KV.get(key, { type: 'json' })) as Grant).resource).toBeUndefined();
      }
      await expect(
        mockEnv.OAUTH_PROVIDER!.exchangeToken({ subjectToken: tokens.access_token, aud: 'https://other.example.com' })
      ).rejects.toMatchObject({ code: 'invalid_target' });

      const refreshed = await refresh(provider, client, tokens.refresh_token);
      expect(refreshed.status).toBe(200);
      const refreshedTokens = await refreshed.json<any>();
      expect(refreshedTokens.resource).toBe(configuredResource);
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });

      const apiRequest = (accessToken: string) =>
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${accessToken}`,
        });
      expect((await provider.fetch(apiRequest(tokens.access_token), mockEnv, mockCtx)).status).toBe(200);
      expect((await provider.fetch(apiRequest(refreshedTokens.access_token), mockEnv, mockCtx)).status).toBe(200);
      await expect(
        mockEnv.OAUTH_PROVIDER!.exchangeToken({ subjectToken: refreshedTokens.access_token })
      ).resolves.toMatchObject({ resource: configuredResource });
    });

    it('keeps a canonical compatibility token usable until refresh migrates its missing-resource grant', async () => {
      const provider = createProvider({ allowTokenExchangeGrant: true });
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key } = await rewriteAsV082MissingResourceGrant();

      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });
      expect((await provider.fetch(apiRequest, mockEnv, mockCtx)).status).toBe(200);
      await expect(mockEnv.OAUTH_PROVIDER!.exchangeToken({ subjectToken: tokens.access_token })).resolves.toMatchObject(
        { resource: configuredResource }
      );
      expect(((await mockEnv.OAUTH_KV.get(key, { type: 'json' })) as Grant).resource).toBeUndefined();

      const refreshed = await refresh(provider, client, tokens.refresh_token);
      expect(refreshed.status).toBe(200);
      await expect(refreshed.json()).resolves.toMatchObject({ resource: configuredResource });
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it('canonicalizes a stored single-element resource array on refresh', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = [configuredResource];
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const response = await refresh(provider, client, tokens.refresh_token);
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ resource: configuredResource });
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it('migrates a stored resource array that contains the configured resource', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = ['https://other.example.com/api', configuredResource];
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const response = await refresh(provider, client, tokens.refresh_token);
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ resource: configuredResource });
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it.each([['mismatched', ['https://other.example.com/api']]])(
      'rejects a stored %s resource array without mutating the grant',
      async (_label, storedResource) => {
        const provider = createProvider();
        const client = await registerClient(provider);
        const tokens = await issueTokens(provider, client);
        const { key, grant } = await getOnlyGrant();
        grant.resource = storedResource;
        await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));
        const grantBefore = await mockEnv.OAUTH_KV.get(key);

        const response = await refresh(provider, client, tokens.refresh_token);
        expect(response.status).toBe(400);
        await expect(response.json()).resolves.toMatchObject({ error: 'invalid_grant' });
        expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
      }
    );

    it('canonicalizes a v0.8.2 refresh grant that already stored the resource', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = 'HTTPS://EXAMPLE.COM/api';
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const response = await refresh(provider, client, tokens.refresh_token);
      expect(response.status).toBe(200);
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it('normalizes a grant whose stored resource differs only by scheme and host case', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = 'HTTPS://EXAMPLE.COM/api';
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));

      const response = await refresh(provider, client, tokens.refresh_token);
      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ resource: configuredResource });
      await expect(mockEnv.OAUTH_KV.get(key, { type: 'json' })).resolves.toMatchObject({
        resource: configuredResource,
      });
    });

    it('rejects a stored empty-fragment resource before refresh mutation', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = configuredResource + '#';
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));
      const grantBefore = await mockEnv.OAUTH_KV.get(key);

      const response = await refresh(provider, client, tokens.refresh_token);
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toMatchObject({ error: 'invalid_grant' });
      expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
    });

    it('does not rewrite a grant bound to a different resource', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key, grant } = await getOnlyGrant();
      grant.resource = 'https://example.com';
      await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));
      const grantBefore = await mockEnv.OAUTH_KV.get(key);

      const blocked = await refresh(provider, client, tokens.refresh_token);
      expect(blocked.status).toBe(400);
      await expect(blocked.json()).resolves.toMatchObject({ error: 'invalid_grant' });
      expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
    });

    // A client repeats its grant's resource on every refresh (RFC 8707 §2.2, and MCP requires
    // it). When the server no longer hosts that resource the grant is what's broken, so the
    // answer must be invalid_grant: MCP SDKs re-authorize on it, and fail on invalid_target.
    it.each([
      ['the resource the grant is bound to', 'https://example.com'],
      ['another resource the server does not host', 'https://other.example.com/api'],
    ] as const)(
      'answers a refresh of a grant bound to an unhosted resource with invalid_grant when it names %s',
      async (_label, requestedResource) => {
        const provider = createProvider();
        const client = await registerClient(provider);
        const tokens = await issueTokens(provider, client);
        const { key, grant } = await getOnlyGrant();
        grant.resource = 'https://example.com';
        await mockEnv.OAUTH_KV.put(key, JSON.stringify(grant));
        const grantBefore = await mockEnv.OAUTH_KV.get(key);
        const tokenCountBefore = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys.length;

        const blocked = await refresh(provider, client, tokens.refresh_token, requestedResource);
        expect(blocked.status).toBe(400);
        await expect(blocked.json()).resolves.toEqual({
          error: 'invalid_grant',
          error_description:
            'The authorization grant is bound to a resource this server no longer serves. Authorize again.',
        });
        expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
        expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(tokenCountBefore);
      }
    );

    it('still answers a refresh that names an unhosted resource for a valid grant with invalid_target', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const { key } = await getOnlyGrant();
      const grantBefore = await mockEnv.OAUTH_KV.get(key);

      const rejected = await refresh(provider, client, tokens.refresh_token, 'https://other.example.com/api');
      expect(rejected.status).toBe(400);
      await expect(rejected.json()).resolves.toEqual({
        error: 'invalid_target',
        error_description: 'The resource parameter must name exactly one configured protected resource',
      });
      expect(await mockEnv.OAUTH_KV.get(key)).toBe(grantBefore);
    });

    it('pins reconstructed authorization requests to canonical and rejects explicit mismatch', async () => {
      const provider = createProvider();
      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const client = await mockEnv.OAUTH_PROVIDER!.createClient({
        redirectUris: [redirectUri],
        tokenEndpointAuthMethod: 'client_secret_post',
      });
      const baseRequest = {
        responseType: 'code' as const,
        clientId: client.clientId,
        redirectUri,
        scope: [],
        state: '',
      };

      const result = await mockEnv.OAUTH_PROVIDER!.completeAuthorization({
        request: baseRequest,
        userId: 'resource-policy-user',
        metadata: {},
        scope: [],
        props: {},
      });
      expect(new URL(result.redirectTo).searchParams.get('code')).toBeTruthy();
      await expect(getOnlyGrant()).resolves.toMatchObject({
        grant: { resource: configuredResource },
      });

      await expect(
        mockEnv.OAUTH_PROVIDER!.completeAuthorization({
          request: { ...baseRequest, resource: 'https://other.example.com/api' },
          userId: 'resource-policy-user',
          metadata: {},
          scope: [],
          props: {},
        })
      ).rejects.toMatchObject({ code: 'invalid_target' });
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(1);
    });

    it('requires token exchange subject and requested audiences to match canonical', async () => {
      const provider = createProvider({ allowTokenExchangeGrant: true });
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client, [configuredResource], configuredResource);

      const exchanged = await mockEnv.OAUTH_PROVIDER!.exchangeToken({ subjectToken: tokens.access_token });
      expect(exchanged.resource).toBe(configuredResource);

      await expect(
        mockEnv.OAUTH_PROVIDER!.exchangeToken({
          subjectToken: tokens.access_token,
          aud: 'https://example.com',
        })
      ).rejects.toMatchObject({ code: 'invalid_target' });
    });

    it('requires exact canonical audiences for internal and external API tokens', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const tokens = await issueTokens(provider, client);
      const validRequest = () =>
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer ' + tokens.access_token,
        });

      expect((await provider.fetch(validRequest(), mockEnv, mockCtx)).status).toBe(200);

      const tokenKey = (await mockEnv.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
      const token = (await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
      token.audience = 'https://example.com';
      await mockEnv.OAUTH_KV.put(tokenKey, JSON.stringify(token));
      expect((await provider.fetch(validRequest(), mockEnv, mockCtx)).status).toBe(401);

      const externalRequest = () =>
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer external-token',
        });
      const withoutAudience = createProvider({
        // @ts-expect-error exercise runtime rejection of a pre-1.0 resolver result.
        resolveExternalToken: async () => ({ props: { external: true } }),
      });
      const broadAudience = createProvider({
        resolveExternalToken: async () => ({ props: { external: true }, audience: 'https://example.com' }),
      });
      const exactAudience = createProvider({
        resolveExternalToken: async () => ({ props: { external: true }, audience: configuredResource }),
      });
      const malformedAudience = createProvider({
        resolveExternalToken: async () =>
          ({ props: { external: true }, audience: { unexpected: true } }) as unknown as ResolveExternalTokenResult,
      });

      expect((await withoutAudience.fetch(externalRequest(), mockEnv, mockCtx)).status).toBe(401);
      expect((await broadAudience.fetch(externalRequest(), mockEnv, mockCtx)).status).toBe(401);
      expect((await exactAudience.fetch(externalRequest(), mockEnv, mockCtx)).status).toBe(200);
      expect((await malformedAudience.fetch(externalRequest(), mockEnv, mockCtx)).status).toBe(401);
    });
  });

  describe('Sensitive response cache headers (RFC 6749 §5.1)', () => {
    async function registerClient(grantTypes?: string[]): Promise<{ client: any; response: Response }> {
      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            ...(grantTypes ? { grant_types: grantTypes } : {}),
            client_name: 'Cache Header Test Client',
            token_endpoint_auth_method: 'client_secret_post',
          })
        ),
        mockEnv,
        mockCtx
      );

      return { client: await response.json<any>(), response };
    }

    async function authorize(clientId: string): Promise<{ code: string; response: Response; redirectUri: string }> {
      const redirectUri = 'https://client.example.com/callback';
      const authUrl = new URL('https://example.com/authorize');
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', clientId);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', 'read write');
      authUrl.searchParams.set('state', 'state-123');

      const response = await oauthProvider.fetch(createMockRequest(authUrl.toString()), mockEnv, mockCtx);
      const location = response.headers.get('Location');
      expect(location).toBeTruthy();
      const code = new URL(location!).searchParams.get('code');
      expect(code).toBeTruthy();

      return { code: code!, response, redirectUri };
    }

    async function exchangeAuthorizationCode(client: any): Promise<{ tokens: any; response: Response }> {
      const { code, redirectUri } = await authorize(client.client_id);
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', client.client_id);
      params.append('client_secret', client.client_secret);

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
      return { tokens: await response.json<any>(), response };
    }

    it('adds no-store and no-cache to dynamic client registration responses', async () => {
      const { client, response } = await registerClient();

      expect(client.client_secret).toBeDefined();
      expectNoCacheHeaders(response);
    });

    it('adds no-store and no-cache to authorization code token responses', async () => {
      const { client } = await registerClient();
      const { tokens, response } = await exchangeAuthorizationCode(client);

      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();
      expectNoCacheHeaders(response);
    });

    it('adds no-store and no-cache to refresh token responses', async () => {
      const { client } = await registerClient();
      const { tokens } = await exchangeAuthorizationCode(client);
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', tokens.refresh_token);
      params.append('client_id', client.client_id);
      params.append('client_secret', client.client_secret);

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
      expectNoCacheHeaders(response);
    });

    it('adds no-store and no-cache to token exchange responses', async () => {
      const { client } = await registerClient([
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ]);
      const { tokens } = await exchangeAuthorizationCode(client);
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', tokens.access_token);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('client_id', client.client_id);
      params.append('client_secret', client.client_secret);

      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
      expectNoCacheHeaders(response);
    });

    it('adds no-store and no-cache to token endpoint error responses', async () => {
      const response = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          'grant_type=authorization_code&code=invalid'
        ),
        mockEnv,
        mockCtx
      );

      expect(response.status).toBe(401);
      expectNoCacheHeaders(response);
    });
  });

  describe('CORS Support', () => {
    it('should handle CORS preflight for API requests', async () => {
      const preflightRequest = createMockRequest('https://example.com/api/test', 'OPTIONS', {
        Origin: 'https://client.example.com',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'Authorization',
      });

      const preflightResponse = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(preflightResponse.status).toBe(204);
      expect(preflightResponse.headers.get('Access-Control-Allow-Origin')).toBe('https://client.example.com');
      expect(preflightResponse.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(preflightResponse.headers.get('Access-Control-Allow-Headers')).toContain('Authorization');
    });

    it("keeps an API handler's own CORS policy, adding only what OAuth clients need", async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: {
          fetch: () =>
            new Response('ok', {
              headers: { 'Access-Control-Allow-Origin': 'https://app.example', 'Access-Control-Allow-Methods': 'GET' },
            }),
        },
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => ({ props: {}, audience: TEST_RESOURCE }),
      });
      const response = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer external-token',
          Origin: 'https://other.example',
        }),
        mockEnv,
        mockCtx
      );
      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://app.example');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('GET');
      expect(response.headers.get('Access-Control-Expose-Headers')).toBe('WWW-Authenticate, Retry-After');
      expect(response.headers.get('Vary')).toBe('Origin');
    });

    it('should add CORS headers to OAuth metadata discovery endpoint', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-authorization-server', 'GET', {
        Origin: 'https://client.example.com',
      });

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://client.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Max-Age')).toBe('86400');
    });

    it('should handle OPTIONS preflight for metadata discovery endpoint', async () => {
      const preflightRequest = createMockRequest(
        'https://example.com/.well-known/oauth-authorization-server',
        'OPTIONS',
        {
          Origin: 'https://spa.example.com',
          'Access-Control-Request-Method': 'GET',
        }
      );

      const response = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://spa.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Max-Age')).toBe('86400');
      expect(response.headers.get('Content-Length')).toBe('0');
    });

    it('should add CORS headers to token endpoint responses', async () => {
      // First create a client and get auth code
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'CORS Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const clientId = client.client_id;
      const clientSecret = client.client_secret;
      const redirectUri = 'https://client.example.com/callback';

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProvider.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Now test token exchange with CORS
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'https://webapp.example.com',
        },
        params.toString()
      );

      const tokenResponse = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(tokenResponse.status).toBe(200);
      expect(tokenResponse.headers.get('Access-Control-Allow-Origin')).toBe('https://webapp.example.com');
      expect(tokenResponse.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(tokenResponse.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(tokenResponse.headers.get('Access-Control-Max-Age')).toBe('86400');
    });

    it('should handle OPTIONS preflight for token endpoint', async () => {
      const preflightRequest = createMockRequest('https://example.com/oauth/token', 'OPTIONS', {
        Origin: 'https://mobile.example.com',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'Content-Type',
      });

      const response = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://mobile.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Max-Age')).toBe('86400');
    });

    it('should add CORS headers to client registration endpoint', async () => {
      const clientData = {
        redirect_uris: ['https://newapp.example.com/callback'],
        client_name: 'New CORS Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        {
          'Content-Type': 'application/json',
          Origin: 'https://admin.example.com',
        },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://admin.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
    });

    it('should handle OPTIONS preflight for client registration endpoint', async () => {
      const preflightRequest = createMockRequest('https://example.com/oauth/register', 'OPTIONS', {
        Origin: 'https://dashboard.example.com',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'Content-Type, Authorization',
      });

      const response = await oauthProvider.fetch(preflightRequest, mockEnv, mockCtx);

      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://dashboard.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
    });

    it('should not add CORS headers when no Origin header is present', async () => {
      const request = createMockRequest('https://example.com/.well-known/oauth-authorization-server');
      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Methods')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Headers')).toBeNull();
    });

    it('should add CORS headers to API error responses', async () => {
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Origin: 'https://client.example.com',
        // No Authorization header - should get 401 error with CORS headers
      });

      const response = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);

      expect(response.status).toBe(401);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://client.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
      expect(response.headers.get('Access-Control-Expose-Headers')).toBe('WWW-Authenticate, Retry-After');
      expect(await response.text()).toBe('');
      expect(response.headers.get('WWW-Authenticate')).not.toContain('error=');
    });

    it('should preserve handler-supplied CORS exposed headers', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: {
          fetch: () =>
            Promise.resolve(
              new Response('ok', {
                headers: { 'Access-Control-Expose-Headers': 'X-Request-Id, www-authenticate' },
              })
            ),
        },
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => ({ props: {}, audience: TEST_RESOURCE }),
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Origin: 'https://client.example.com',
        Authorization: 'Bearer external-token',
      });

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Expose-Headers')).toBe('X-Request-Id, www-authenticate, Retry-After');
    });

    it('should add CORS headers to token endpoint error responses', async () => {
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', 'invalid-code');
      params.append('client_id', 'invalid-client');

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'https://evil.example.com',
        },
        params.toString()
      );

      const response = await oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);

      expect(response.status).toBe(401); // Should be an error
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://evil.example.com');
      expect(response.headers.get('Access-Control-Allow-Methods')).toBe('*');
      expect(response.headers.get('Access-Control-Allow-Headers')).toBe('Authorization, *');
    });

    it('should not add CORS headers to default handler responses', async () => {
      const defaultRequest = createMockRequest('https://example.com/some-other-route', 'GET', {
        Origin: 'https://client.example.com',
      });

      const response = await oauthProvider.fetch(defaultRequest, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      // CORS headers should NOT be added to default handler responses
      expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Methods')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Headers')).toBeNull();
    });
  });

  describe('Token Exchange Callback', () => {
    // Test with provider that has token exchange callback
    let oauthProviderWithCallback: OAuthProvider<TestEnv>;
    let callbackInvocations: any[] = [];
    let mockEnv: TestEnv;
    let mockCtx: MockExecutionContext;

    // Helper function to create a test OAuth provider with a token exchange callback
    function createProviderWithCallback() {
      callbackInvocations = [];

      const tokenExchangeCallback = async (options: any) => {
        // Record that the callback was called and with what arguments
        callbackInvocations.push({ ...options });

        // Return different props based on the grant type
        if (options.grantType === 'authorization_code') {
          return {
            accessTokenProps: {
              ...options.props,
              tokenSpecific: true,
              tokenUpdatedAt: 'auth_code_flow',
            },
            newProps: {
              ...options.props,
              grantUpdated: true,
            },
          };
        } else if (options.grantType === 'refresh_token') {
          return {
            accessTokenProps: {
              ...options.props,
              tokenSpecific: true,
              tokenUpdatedAt: 'refresh_token_flow',
            },
            newProps: {
              ...options.props,
              grantUpdated: true,
              refreshCount: (options.props.refreshCount || 0) + 1,
            },
          };
        }
      };

      return new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        accessTokenTTL: 3600,
        tokenExchangeCallback,
      });
    }

    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    // Helper to create a test client
    async function createTestClient() {
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProviderWithCallback.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      clientId = client.client_id;
      clientSecret = client.client_secret;
      redirectUri = 'https://client.example.com/callback';
    }

    beforeEach(async () => {
      // Reset mocks before each test
      vi.resetAllMocks();

      // Create fresh instances for each test
      mockEnv = createMockEnv();
      mockCtx = new MockExecutionContext();

      // Create OAuth provider with test configuration and callback
      oauthProviderWithCallback = createProviderWithCallback();

      // Create a test client
      await createTestClient();
    });

    afterEach(() => {
      // Clean up KV storage after each test
      mockEnv.OAUTH_KV.clear();
    });

    it('should call the callback during authorization code flow', async () => {
      // First get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProviderWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Reset callback invocations tracking before token exchange
      callbackInvocations = [];

      // Exchange code for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await oauthProviderWithCallback.fetch(tokenRequest, mockEnv, mockCtx);

      // Check that the token exchange was successful
      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();
      expect(tokens.access_token).toBeDefined();

      // Check that the callback was called once
      expect(callbackInvocations.length).toBe(1);

      // Check that callback was called with correct arguments
      const callbackArgs = callbackInvocations[0];
      expect(callbackArgs.grantType).toBe('authorization_code');
      expect(callbackArgs.clientId).toBe(clientId);
      expect(callbackArgs.grantId).toEqual(expect.any(String));
      expect(callbackArgs.grantId.length).toBeGreaterThan(0);
      expect(callbackArgs.props).toEqual({ userId: 'test-user-123', username: 'TestUser' });

      // Use the token to access API
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });

      const apiResponse = await oauthProviderWithCallback.fetch(apiRequest, mockEnv, mockCtx);
      expect(apiResponse.status).toBe(200);

      // Check that the API received the token-specific props from the callback
      const apiData = await apiResponse.json<any>();
      expect(apiData.user).toEqual({
        userId: 'test-user-123',
        username: 'TestUser',
        tokenSpecific: true,
        tokenUpdatedAt: 'auth_code_flow',
      });
    });

    it('should call the callback during refresh token flow', async () => {
      // First get an auth code and exchange it for tokens
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await oauthProviderWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange code for tokens
      const codeParams = new URLSearchParams();
      codeParams.append('grant_type', 'authorization_code');
      codeParams.append('code', code);
      codeParams.append('redirect_uri', redirectUri);
      codeParams.append('client_id', clientId);
      codeParams.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        codeParams.toString()
      );

      const tokenResponse = await oauthProviderWithCallback.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Reset the callback invocations tracking before refresh
      callbackInvocations = [];

      // Now use the refresh token
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await oauthProviderWithCallback.fetch(refreshRequest, mockEnv, mockCtx);

      // Check that the refresh was successful
      expect(refreshResponse.status).toBe(200);
      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.access_token).toBeDefined();

      // Check that the callback was called once
      expect(callbackInvocations.length).toBe(1);

      // Check that callback was called with correct arguments
      const callbackArgs = callbackInvocations[0];
      expect(callbackArgs.grantType).toBe('refresh_token');
      expect(callbackArgs.clientId).toBe(clientId);
      expect(callbackArgs.grantId).toEqual(expect.any(String));
      expect(callbackArgs.grantId.length).toBeGreaterThan(0);

      // The props are from the updated grant during auth code flow
      expect(callbackArgs.props).toEqual({
        userId: 'test-user-123',
        username: 'TestUser',
        grantUpdated: true,
      });

      // Use the new token to access API
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });

      const apiResponse = await oauthProviderWithCallback.fetch(apiRequest, mockEnv, mockCtx);
      expect(apiResponse.status).toBe(200);

      // Check that the API received the token-specific props from the refresh callback
      const apiData = await apiResponse.json<any>();
      expect(apiData.user).toEqual({
        userId: 'test-user-123',
        username: 'TestUser',
        grantUpdated: true,
        tokenSpecific: true,
        tokenUpdatedAt: 'refresh_token_flow',
      });

      // Do a second refresh to verify that grant props are properly updated
      const refresh2Params = new URLSearchParams();
      refresh2Params.append('grant_type', 'refresh_token');
      refresh2Params.append('refresh_token', newTokens.refresh_token);
      refresh2Params.append('client_id', clientId);
      refresh2Params.append('client_secret', clientSecret);

      // Reset the callback invocations before second refresh
      callbackInvocations = [];

      const refresh2Request = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refresh2Params.toString()
      );

      const refresh2Response = await oauthProviderWithCallback.fetch(refresh2Request, mockEnv, mockCtx);
      const newerTokens = await refresh2Response.json();

      // Check that the refresh count was incremented in the grant props
      expect(callbackInvocations.length).toBe(1);
      expect(callbackInvocations[0].props.refreshCount).toBe(1);
    });

    it('should expose the same grantId to the callback across the auth-code exchange and subsequent refreshes', async () => {
      // Drive a fresh auth-code -> token exchange and capture grantId.
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=stable-grant-id`
      );
      const authResponse = await oauthProviderWithCallback.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const codeParams = new URLSearchParams();
      codeParams.append('grant_type', 'authorization_code');
      codeParams.append('code', code);
      codeParams.append('redirect_uri', redirectUri);
      codeParams.append('client_id', clientId);
      codeParams.append('client_secret', clientSecret);

      callbackInvocations = [];
      const tokenResponse = await oauthProviderWithCallback.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          codeParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();
      expect(callbackInvocations.length).toBe(1);
      const grantIdFromAuthCode = callbackInvocations[0].grantId;
      expect(grantIdFromAuthCode).toEqual(expect.any(String));
      expect(grantIdFromAuthCode.length).toBeGreaterThan(0);

      // Refresh once and assert the grantId is the same value.
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      callbackInvocations = [];
      const refreshResponse = await oauthProviderWithCallback.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          refreshParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(refreshResponse.status).toBe(200);
      expect(callbackInvocations.length).toBe(1);
      expect(callbackInvocations[0].grantId).toBe(grantIdFromAuthCode);
    });

    it('should update token props during refresh when explicitly provided', async () => {
      // Create a provider with a callback that returns both accessTokenProps and newProps
      // but with different values for each
      const differentPropsCallback = async (options: any) => {
        if (options.grantType === 'refresh_token') {
          return {
            accessTokenProps: {
              ...options.props,
              refreshed: true,
              tokenOnly: true,
            },
            newProps: {
              ...options.props,
              grantUpdated: true,
            },
          };
        }
        return undefined;
      };

      const refreshPropsProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        tokenExchangeCallback: differentPropsCallback,
      });

      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Refresh Props Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await refreshPropsProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const testClientId = client.client_id;
      const testClientSecret = client.client_secret;
      const testRedirectUri = 'https://client.example.com/callback';

      // Get an auth code and exchange it for tokens
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${testClientId}` +
          `&redirect_uri=${encodeURIComponent(testRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await refreshPropsProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', testRedirectUri);
      params.append('client_id', testClientId);
      params.append('client_secret', testClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await refreshPropsProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Now do a refresh token exchange
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', testClientId);
      refreshParams.append('client_secret', testClientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await refreshPropsProvider.fetch(refreshRequest, mockEnv, mockCtx);
      const newTokens = await refreshResponse.json<any>();

      // Use the new token to access API
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });

      const apiResponse = await refreshPropsProvider.fetch(apiRequest, mockEnv, mockCtx);
      const apiData = await apiResponse.json<any>();

      // The access token should contain the token-specific props from the refresh callback
      expect(apiData.user).toHaveProperty('refreshed', true);
      expect(apiData.user).toHaveProperty('tokenOnly', true);
      expect(apiData.user).not.toHaveProperty('grantUpdated');
    });

    it('should handle callback that returns only accessTokenProps or only newProps', async () => {
      // Create a provider with a callback that returns only accessTokenProps for auth code
      // and only newProps for refresh token
      // Note: With the enhanced implementation, when only newProps is returned
      // without accessTokenProps, the token props will inherit from newProps
      const propsCallback = async (options: any) => {
        if (options.grantType === 'authorization_code') {
          return {
            accessTokenProps: { ...options.props, tokenOnly: true },
          };
        } else if (options.grantType === 'refresh_token') {
          return {
            newProps: { ...options.props, grantOnly: true },
          };
        }
      };

      const specialProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        tokenExchangeCallback: propsCallback,
      });

      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Token Props Only Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await specialProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const testClientId = client.client_id;
      const testClientSecret = client.client_secret;
      const testRedirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${testClientId}` +
          `&redirect_uri=${encodeURIComponent(testRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await specialProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', testRedirectUri);
      params.append('client_id', testClientId);
      params.append('client_secret', testClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await specialProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Verify the token has the tokenOnly property when used for API access
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });

      const apiResponse = await specialProvider.fetch(apiRequest, mockEnv, mockCtx);
      const apiData = await apiResponse.json<any>();
      expect(apiData.user.tokenOnly).toBe(true);

      // Now do a refresh token exchange
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', testClientId);
      refreshParams.append('client_secret', testClientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await specialProvider.fetch(refreshRequest, mockEnv, mockCtx);
      const newTokens = await refreshResponse.json<any>();

      // Use the new token to access API
      const api2Request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });

      const api2Response = await specialProvider.fetch(api2Request, mockEnv, mockCtx);
      const api2Data = await api2Response.json<any>();

      // With the enhanced implementation, the token props now inherit from grant props
      // when only newProps is returned but accessTokenProps is not specified
      expect(api2Data.user).toEqual({
        userId: 'test-user-123',
        username: 'TestUser',
        grantOnly: true, // This is now included in the token props
      });
    });

    it('should allow customizing access token TTL via callback', async () => {
      // Create a provider with a callback that customizes TTL
      const customTtlCallback = async (options: any) => {
        if (options.grantType === 'refresh_token') {
          // Return custom TTL for the access token
          return {
            accessTokenProps: { ...options.props, customTtl: true },
            accessTokenTTL: 7200, // 2 hours instead of default
          };
        }
        return undefined;
      };

      const customTtlProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        accessTokenTTL: 3600, // Default 1 hour
        tokenExchangeCallback: customTtlCallback,
      });

      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Custom TTL Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await customTtlProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const testClientId = client.client_id;
      const testClientSecret = client.client_secret;
      const testRedirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${testClientId}` +
          `&redirect_uri=${encodeURIComponent(testRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await customTtlProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', testRedirectUri);
      params.append('client_id', testClientId);
      params.append('client_secret', testClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await customTtlProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Now do a refresh
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', testClientId);
      refreshParams.append('client_secret', testClientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await customTtlProvider.fetch(refreshRequest, mockEnv, mockCtx);
      const newTokens = await refreshResponse.json<any>();

      // Verify that the TTL is from the callback, not the default
      expect(newTokens.expires_in).toBe(7200);

      // Verify the token contains our custom property
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });

      const apiResponse = await customTtlProvider.fetch(apiRequest, mockEnv, mockCtx);
      const apiData = await apiResponse.json<any>();
      expect(apiData.user.customTtl).toBe(true);
    });

    it('should handle callback that returns undefined (keeping original props)', async () => {
      // Create a provider with a callback that returns undefined
      const noopCallback = async (options: any) => {
        // Don't return anything, which should keep the original props
        return undefined;
      };

      const noopProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        tokenExchangeCallback: noopCallback,
      });

      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Noop Callback Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await noopProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const testClientId = client.client_id;
      const testClientSecret = client.client_secret;
      const testRedirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${testClientId}` +
          `&redirect_uri=${encodeURIComponent(testRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await noopProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', testRedirectUri);
      params.append('client_id', testClientId);
      params.append('client_secret', testClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await noopProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();

      // Verify the token has the original props when used for API access
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      });

      const apiResponse = await noopProvider.fetch(apiRequest, mockEnv, mockCtx);
      const apiData = await apiResponse.json<any>();

      // The props should be the original ones (no change)
      expect(apiData.user).toEqual({ userId: 'test-user-123', username: 'TestUser' });
    });

    it('should correctly handle the previous refresh token when callback updates grant props', async () => {
      // This test verifies fixes for two bugs:
      // 1. previousRefreshTokenWrappedKey not being re-wrapped when grant props change
      // 2. accessTokenProps not inheriting from newProps when only newProps is returned
      let callCount = 0;
      const propUpdatingCallback = async (options: any) => {
        callCount++;
        if (options.grantType === 'refresh_token') {
          const updatedProps = {
            ...options.props,
            updatedCount: (options.props.updatedCount || 0) + 1,
          };

          // Only return newProps to test that accessTokenProps will inherit from it
          return {
            // Return new props to trigger the re-encryption with a new key
            newProps: updatedProps,
            // Intentionally not setting accessTokenProps to verify inheritance works
          };
        }
        return undefined;
      };

      const testProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        tokenExchangeCallback: propUpdatingCallback,
      });

      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Key-Rewrapping Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await testProvider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const testClientId = client.client_id;
      const testClientSecret = client.client_secret;
      const testRedirectUri = 'https://client.example.com/callback';

      // Get an auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${testClientId}` +
          `&redirect_uri=${encodeURIComponent(testRedirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await testProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', testRedirectUri);
      params.append('client_id', testClientId);
      params.append('client_secret', testClientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await testProvider.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      const refreshToken = tokens.refresh_token;

      // Reset the callback invocations before refresh
      callCount = 0;

      // First refresh - this will update the grant props and re-encrypt them with a new key
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', refreshToken);
      refreshParams.append('client_id', testClientId);
      refreshParams.append('client_secret', testClientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );

      const refreshResponse = await testProvider.fetch(refreshRequest, mockEnv, mockCtx);
      expect(refreshResponse.status).toBe(200);

      // The callback should have been called once for the refresh
      expect(callCount).toBe(1);

      // Get the new tokens from the first refresh
      const newTokens = await refreshResponse.json<any>();

      // Get the refresh token's corresponding token data to verify it has the updated props
      const apiRequest1 = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${newTokens.access_token}`,
      });

      const apiResponse1 = await testProvider.fetch(apiRequest1, mockEnv, mockCtx);
      const apiData1 = await apiResponse1.json<any>();

      // Print the actual API response to debug
      console.log('First API response:', JSON.stringify(apiData1));

      // Verify that the token has the updated props (updatedCount should be 1)
      expect(apiData1.user.updatedCount).toBe(1);

      // Reset callCount before the second refresh
      callCount = 0;

      // Now try to use the SAME refresh token again (which should work once due to token rotation)
      // With the bug, this would fail because previousRefreshTokenWrappedKey wasn't re-wrapped with the new key
      const secondRefreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString() // Using same params with the same refresh token
      );

      const secondRefreshResponse = await testProvider.fetch(secondRefreshRequest, mockEnv, mockCtx);

      // With the bug, this would fail with an error.
      // When fixed, it should succeed because the previous refresh token is still valid once.
      expect(secondRefreshResponse.status).toBe(200);

      const secondTokens = await secondRefreshResponse.json<any>();
      expect(secondTokens.access_token).toBeDefined();

      // The callback should have been called again
      expect(callCount).toBe(1);

      // Use the token to access API and verify it has the updated props
      const apiRequest2 = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${secondTokens.access_token}`,
      });

      const apiResponse2 = await testProvider.fetch(apiRequest2, mockEnv, mockCtx);
      const apiData2 = await apiResponse2.json<any>();

      // The updatedCount should be 2 now (incremented again during the second refresh)
      expect(apiData2.user.updatedCount).toBe(2);
    });

    it('should apply accessTokenScope from callback during auth code exchange', async () => {
      const scopeCallback = async (options: any) => {
        if (options.grantType === 'authorization_code') {
          return {
            // Override: only grant 'read' regardless of what was requested
            accessTokenScope: ['read'],
          };
        }
      };

      const scopeProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        tokenExchangeCallback: scopeCallback,
      });

      // Register client
      const regReq = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Scope Test',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const regRes = await scopeProvider.fetch(regReq, mockEnv, mockCtx);
      const client = await regRes.json<any>();

      // Authorize with broad scopes
      const authReq = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}` +
          `&scope=read%20write%20profile&state=xyz`
      );
      const authRes = await scopeProvider.fetch(authReq, mockEnv, mockCtx);
      const code = new URL(authRes.headers.get('Location')!).searchParams.get('code')!;

      // Exchange code
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', 'https://client.example.com/callback');
      params.append('client_id', client.client_id);
      params.append('client_secret', client.client_secret);

      const tokenReq = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenRes = await scopeProvider.fetch(tokenReq, mockEnv, mockCtx);
      expect(tokenRes.status).toBe(200);
      const tokens = await tokenRes.json<any>();
      // Callback forced scope to 'read' only
      expect(tokens.scope).toBe('read');
    });

    it('should apply accessTokenScope from callback during refresh token exchange', async () => {
      let refreshCount = 0;
      const scopeCallback = async (options: any) => {
        if (options.grantType === 'refresh_token') {
          refreshCount++;
          return {
            // On refresh, narrow to write only
            accessTokenScope: ['write'],
          };
        }
      };

      const scopeProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        tokenExchangeCallback: scopeCallback,
      });

      // Register client
      const regReq = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Refresh Scope Test',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const regRes = await scopeProvider.fetch(regReq, mockEnv, mockCtx);
      const client = await regRes.json<any>();

      // Get tokens via auth code
      const authReq = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}` +
          `&scope=read%20write&state=xyz`
      );
      const authRes = await scopeProvider.fetch(authReq, mockEnv, mockCtx);
      const code = new URL(authRes.headers.get('Location')!).searchParams.get('code')!;

      const codeParams = new URLSearchParams();
      codeParams.append('grant_type', 'authorization_code');
      codeParams.append('code', code);
      codeParams.append('redirect_uri', 'https://client.example.com/callback');
      codeParams.append('client_id', client.client_id);
      codeParams.append('client_secret', client.client_secret);

      const tokenRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          codeParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      const tokens = await tokenRes.json<any>();
      expect(tokens.scope).toBe('read write'); // No callback for auth_code, full scopes

      // Now refresh
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', client.client_id);
      refreshParams.append('client_secret', client.client_secret);

      const refreshRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          refreshParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(refreshRes.status).toBe(200);
      const newTokens = await refreshRes.json<any>();
      // Callback forced scope to 'write' only on refresh
      expect(newTokens.scope).toBe('write');
      expect(refreshCount).toBe(1);
    });

    it('should apply accessTokenScope from callback within subject token scopes during token exchange', async () => {
      let tokenExchangeCount = 0;
      const scopeCallback = async (options: any) => {
        if (options.grantType === 'urn:ietf:params:oauth:grant-type:token-exchange') {
          tokenExchangeCount++;
          return {
            allowCrossClientExchange: true,
            accessTokenScope: tokenExchangeCount === 1 ? ['read'] : ['read', 'write', 'profile'],
          };
        }
      };

      const scopeProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'profile'],
        allowTokenExchangeGrant: true,
        tokenExchangeCallback: scopeCallback,
      });

      // Register original client
      const regReq1 = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://original.example.com/callback'],
          client_name: 'Original',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const regRes1 = await scopeProvider.fetch(regReq1, mockEnv, mockCtx);
      const origClient = await regRes1.json<any>();

      // Register exchange client
      const regReq2 = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://exchange.example.com/callback'],
          grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
          client_name: 'Exchange',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );
      const regRes2 = await scopeProvider.fetch(regReq2, mockEnv, mockCtx);
      const exchClient = await regRes2.json<any>();

      // Get a token with broad scopes
      const authReq = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${origClient.client_id}` +
          `&redirect_uri=${encodeURIComponent('https://original.example.com/callback')}` +
          `&scope=read%20write%20profile&state=xyz`
      );
      const authRes = await scopeProvider.fetch(authReq, mockEnv, mockCtx);
      const code = new URL(authRes.headers.get('Location')!).searchParams.get('code')!;

      const codeParams = new URLSearchParams();
      codeParams.append('grant_type', 'authorization_code');
      codeParams.append('code', code);
      codeParams.append('redirect_uri', 'https://original.example.com/callback');
      codeParams.append('client_id', origClient.client_id);
      codeParams.append('client_secret', origClient.client_secret);

      const tokenRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          codeParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      const tokens = await tokenRes.json<any>();

      // Now exchange — request all scopes, but callback should restrict to 'read'
      const exchParams = new URLSearchParams();
      exchParams.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      exchParams.append('subject_token', tokens.access_token);
      exchParams.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      exchParams.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      exchParams.append('scope', 'read write profile'); // Request all

      const exchRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${exchClient.client_id}:${exchClient.client_secret}`)}`,
          },
          exchParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(exchRes.status).toBe(200);
      const newTokens = await exchRes.json<any>();
      expect(newTokens.scope).toBe('read');

      // Exchange the narrowed token again. The callback's scope remains bounded by
      // the scopes carried by the subject token.
      const chainedParams = new URLSearchParams();
      chainedParams.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      chainedParams.append('subject_token', newTokens.access_token);
      chainedParams.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      chainedParams.append('requested_token_type', 'urn:ietf:params:oauth:token-type:access_token');

      const chainedRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${exchClient.client_id}:${exchClient.client_secret}`)}`,
          },
          chainedParams.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(chainedRes.status).toBe(200);
      const chainedTokens = await chainedRes.json<any>();
      expect(chainedTokens.scope).toBe('read');
    });

    it('should clamp accessTokenScope from callback to grant scopes', async () => {
      const scopeCallback = async (options: any) => {
        return {
          // Callback tries to grant 'admin' which is not in the grant
          accessTokenScope: ['read', 'admin'],
        };
      };

      const scopeProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write', 'admin'],
        tokenExchangeCallback: scopeCallback,
      });

      // Register client
      const regReq = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          client_name: 'Clamp Test',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const regRes = await scopeProvider.fetch(regReq, mockEnv, mockCtx);
      const client = await regRes.json<any>();

      // Authorize with 'read write' only (not admin)
      const authReq = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}` +
          `&scope=read%20write&state=xyz`
      );
      const authRes = await scopeProvider.fetch(authReq, mockEnv, mockCtx);
      const code = new URL(authRes.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', 'https://client.example.com/callback');
      params.append('client_id', client.client_id);
      params.append('client_secret', client.client_secret);

      const tokenRes = await scopeProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenRes.status).toBe(200);
      const tokens = await tokenRes.json<any>();
      // Callback requested ['read', 'admin'] but grant only had ['read', 'write']
      // downscope() should filter to just 'read'
      expect(tokens.scope).toBe('read');
    });
  });

  describe('Token Endpoint Callback Error Handling', () => {
    // Tests covering structured `/token` error responses produced when a
    // `tokenExchangeCallback` (or any code it calls) throws an `OAuthError`.
    // The provider catches `OAuthError` instances at the token endpoint
    // and converts them into standard OAuth 2.0 error responses; anything
    // else thrown surfaces as `500 Internal Server Error`.

    let mockEnv: TestEnv;
    let mockCtx: MockExecutionContext;
    let clientId: string;
    let clientSecret: string;
    const redirectUri = 'https://client.example.com/callback';

    function buildProvider(callback: (options: any) => Promise<any> | any): OAuthProvider<TestEnv> {
      return new OAuthProvider({
        apiRoute: ['/api/', 'https://example.com/v2/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        accessTokenTTL: 3600,
        allowTokenExchangeGrant: true,
        tokenExchangeCallback: callback,
      });
    }

    async function registerClient(provider: OAuthProvider<TestEnv>, grantTypes?: string[]) {
      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [redirectUri],
          ...(grantTypes ? { grant_types: grantTypes } : {}),
          client_name: 'Test Client',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const response = await provider.fetch(registerRequest, mockEnv, mockCtx);
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    }

    async function getRefreshToken(
      provider: OAuthProvider<TestEnv>
    ): Promise<{ accessToken: string; refreshToken: string }> {
      // Run an authorization_code flow to mint a refresh token.
      // We use a no-op callback for this leg so the callback errors
      // under test only fire on the refresh_token grant we run after.
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );
      const authResponse = await provider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenResponse = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(200);
      const tokens = await tokenResponse.json<any>();
      return { accessToken: tokens.access_token, refreshToken: tokens.refresh_token };
    }

    async function refreshWithToken(provider: OAuthProvider<TestEnv>, refreshToken: string): Promise<Response> {
      const params = new URLSearchParams();
      params.append('grant_type', 'refresh_token');
      params.append('refresh_token', refreshToken);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function exchangeAccessToken(provider: OAuthProvider<TestEnv>, accessToken: string): Promise<Response> {
      const params = new URLSearchParams();
      params.append('grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange');
      params.append('subject_token', accessToken);
      params.append('subject_token_type', 'urn:ietf:params:oauth:token-type:access_token');
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    beforeEach(() => {
      vi.resetAllMocks();
      mockEnv = createMockEnv();
      mockCtx = new MockExecutionContext();
    });

    afterEach(() => {
      mockEnv.OAUTH_KV.clear();
    });

    it('preserves successful refresh token exchanges (regression guard)', async () => {
      // The new try/catch must not affect callbacks that return a normal
      // success result — only ones that throw `OAuthError`. This guards
      // against accidentally swallowing the happy path.
      let calls = 0;
      const provider = buildProvider(async (options: any) => {
        calls++;
        if (options.grantType === 'refresh_token') {
          return { newProps: { ...options.props, rotated: true }, accessTokenTTL: 1234 };
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(200);
      const tokens = await response.json<any>();
      expect(tokens.access_token).toEqual(expect.any(String));
      expect(tokens.refresh_token).toEqual(expect.any(String));
      expect(tokens.expires_in).toBe(1234);
      expect(tokens.token_type).toBe('bearer');
      expect(tokens.scope).toBe('read write');
      expect(calls).toBeGreaterThanOrEqual(2); // auth_code + refresh_token
    });

    it('converts a thrown OAuthError on refresh_token into a structured response', async () => {
      // Primary use case: the upstream OAuth provider rejected our
      // refresh token. We surface this to the client as a standard
      // OAuth `invalid_grant` so it stops retrying with a dead token.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new OAuthError('invalid_grant', { description: 'upstream refresh token is invalid' });
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(400);
      expect(response.headers.get('Content-Type')).toBe('application/json');
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'upstream refresh token is invalid',
      });
      // No `Retry-After` unless the caller sets one in `headers`.
      expect(response.headers.get('Retry-After')).toBeNull();
    });

    it('emits Retry-After from `headers` on a 429 OAuthError', async () => {
      // The standard "upstream rate-limited us" case. The caller mirrors
      // whatever Retry-After the upstream sent (or picks their own).
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new OAuthError('temporarily_unavailable', {
            description: 'refresh already in progress',
            statusCode: 429,
            headers: { 'Retry-After': '12' },
          });
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(429);
      expect(response.headers.get('Retry-After')).toBe('12');
      await expect(response.json()).resolves.toEqual({
        error: 'temporarily_unavailable',
        error_description: 'refresh already in progress',
      });
    });

    it('does not add Retry-After by default on 429 (no magic value)', async () => {
      // Pinning that the library does not invent a Retry-After. If the
      // caller cares about retries they must set the header explicitly;
      // otherwise we don't pretend to know.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new OAuthError('temporarily_unavailable', { description: 'unavailable', statusCode: 429 });
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(429);
      expect(response.headers.get('Retry-After')).toBeNull();
    });

    it('passes through additional custom headers from `headers`', async () => {
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new OAuthError('invalid_grant', {
            description: 'upstream rejected',
            headers: { 'X-Trace-Id': 'abc-123' },
          });
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(400);
      expect(response.headers.get('X-Trace-Id')).toBe('abc-123');
    });

    it('converts a thrown OAuthError on authorization_code into a structured response', async () => {
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'authorization_code') {
          throw new OAuthError('invalid_grant', { description: 'upstream code rejected' });
        }
        return undefined;
      });
      await registerClient(provider);

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=xyz123`
      );
      const authResponse = await provider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenResponse = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          params.toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(tokenResponse.status).toBe(400);
      await expect(tokenResponse.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'upstream code rejected',
      });
    });

    it('converts a thrown OAuthError on token-exchange into a structured response', async () => {
      // Token exchange has its own inner catch to convert OAuthError from the
      // core exchange helper, so keep explicit coverage that callback-thrown
      // OAuthError still reaches the token endpoint structured response path.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'urn:ietf:params:oauth:grant-type:token-exchange') {
          throw new OAuthError('invalid_grant', { description: 'upstream token exchange rejected' });
        }
        return undefined;
      });
      await registerClient(provider, [
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ]);
      const { accessToken } = await getRefreshToken(provider);

      const tokenResponse = await exchangeAccessToken(provider, accessToken);
      expect(tokenResponse.status).toBe(400);
      await expect(tokenResponse.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'upstream token exchange rejected',
      });
    });

    it('propagates OAuthError thrown deep in the callback call stack', async () => {
      // The whole point of `throw OAuthError`: errors from any depth
      // bubble naturally without each layer having to plumb a result
      // object back up.
      async function inner() {
        throw new OAuthError('invalid_grant', { description: 'upstream refresh token is invalid' });
      }
      async function middle() {
        return await inner();
      }
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          return { newProps: await middle() };
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'upstream refresh token is invalid',
      });
    });

    it('allows custom string codes in the exported OAuthError class', async () => {
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new OAuthError('access_denied', {
            description: 'custom code understood by this client',
            statusCode: 403,
          });
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      const response = await refreshWithToken(provider, refreshToken);
      expect(response.status).toBe(403);
      await expect(response.json()).resolves.toEqual({
        error: 'access_denied',
        error_description: 'custom code understood by this client',
      });
    });

    it('does not convert ExternalTokenError at the token endpoint', async () => {
      const error = new ExternalTokenError('temporarily_unavailable', {
        description: 'external validator only',
        statusCode: 503,
      });
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') throw error;
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      await expect(refreshWithToken(provider, refreshToken)).rejects.toBe(error);
    });

    it('lets app-local OAuthError classes surface as 500 (use the exported class)', async () => {
      class LocalOAuthError extends Error {
        name = 'OAuthError';
        constructor(
          public code: string,
          public description: string,
          public statusCode = 400
        ) {
          super(description);
        }
      }

      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new LocalOAuthError('temporarily_unavailable', 'local OAuthError class', 429);
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      await expect(refreshWithToken(provider, refreshToken)).rejects.toThrow('local OAuthError class');
    });

    it('lets non-OAuthError throws surface as 500 (does not swallow real bugs)', async () => {
      // Anything that is not an OAuthError must bubble up so
      // unexpected failures stay visible — we deliberately do not
      // catch-everything-and-return-400, which would mask real bugs.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw new Error('unexpected failure');
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      await expect(refreshWithToken(provider, refreshToken)).rejects.toThrow('unexpected failure');
    });

    it('lets Error instances with a `code` field surface as 500', async () => {
      // Confirms we are not duck-typing arbitrary Error instances. Only this
      // package's exported OAuthError class is converted into a structured
      // response.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          const err: any = new Error('looks like an OAuth error but is not');
          err.code = 'invalid_grant';
          throw err;
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      await expect(refreshWithToken(provider, refreshToken)).rejects.toThrow('looks like an OAuth error but is not');
    });

    it('lets thrown plain objects with a `code` field surface as 500', async () => {
      // Confirms we are not duck-typing arbitrary objects. Only this
      // package's exported OAuthError class is converted into a structured
      // response.
      const provider = buildProvider(async (options: any) => {
        if (options.grantType === 'refresh_token') {
          throw { code: 'invalid_grant', message: 'plain object OAuth-ish error' };
        }
        return undefined;
      });
      await registerClient(provider);
      const { refreshToken } = await getRefreshToken(provider);

      await expect(refreshWithToken(provider, refreshToken)).rejects.toMatchObject({
        code: 'invalid_grant',
        message: 'plain object OAuth-ish error',
      });
    });
  });

  describe('Error Handling with onError Callback', () => {
    it('should use the default onError callback that logs a warning', async () => {
      // Spy on console.warn to check default behavior
      const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

      // Create a request that will trigger an error
      const invalidTokenRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer invalid-token',
      });

      const response = await oauthProvider.fetch(invalidTokenRequest, mockEnv, mockCtx);

      // Verify the error response
      expect(response.status).toBe(401);
      const error = await response.json<any>();
      expect(error.error).toBe('invalid_token');

      // Verify the default onError callback was triggered and logged a warning
      expect(consoleWarnSpy).toHaveBeenCalledWith(expect.stringContaining('OAuth error response: 401 invalid_token'));

      // Restore the spy
      consoleWarnSpy.mockRestore();
    });

    it('should allow custom onError callback to modify the error response', async () => {
      // Create a provider with custom onError callback
      const customErrorProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        onError: ({ code, description, status }) => {
          // Return a completely different response
          return new Response(
            JSON.stringify({
              custom_error: true,
              original_code: code,
              custom_message: `Custom error handler: ${description}`,
            }),
            {
              status,
              headers: {
                'Content-Type': 'application/json',
                'X-Custom-Error': 'true',
              },
            }
          );
        },
      });

      // Create a request that will trigger an error
      const invalidTokenRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer invalid-token',
      });

      const response = await customErrorProvider.fetch(invalidTokenRequest, mockEnv, mockCtx);

      // Verify the custom error response
      expect(response.status).toBe(401); // Status should be preserved
      expect(response.headers.get('X-Custom-Error')).toBe('true');

      const error = await response.json<any>();
      expect(error.custom_error).toBe(true);
      expect(error.original_code).toBe('invalid_token');
      expect(error.custom_message).toContain('Custom error handler');
    });

    it('should use standard error response when onError returns void', async () => {
      // Create a provider with a callback that performs a side effect but doesn't return a response
      let callbackInvoked = false;
      const sideEffectProvider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        onError: () => {
          callbackInvoked = true;
          // No return - should use standard error response
        },
      });

      // Create a request that will trigger an error
      const invalidRequest = createMockRequest('https://example.com/oauth/token', 'POST', {
        'Content-Type': 'application/x-www-form-urlencoded',
      });

      const response = await sideEffectProvider.fetch(invalidRequest, mockEnv, mockCtx);

      // Verify the standard error response
      expect(response.status).toBe(401);
      const error = await response.json<any>();
      expect(error.error).toBe('invalid_client');

      // Verify callback was invoked
      expect(callbackInvoked).toBe(true);
    });
  });

  describe('OAuthHelpers', () => {
    it('holds createClient and updateClient to the grant and response types this server implements', async () => {
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const oauth = mockEnv.OAUTH_PROVIDER!;
      const redirectUris = ['https://client.example.com/callback'];

      // Implicit isn't implemented: a client registered for it would fail every authorization.
      await expect(
        oauth.createClient({ redirectUris, grantTypes: ['implicit'], responseTypes: ['token'] })
      ).rejects.toThrow('Unsupported grant_type: implicit');
      await expect(
        oauth.createClient({ redirectUris, grantTypes: ['refresh_token'], responseTypes: ['code'] })
      ).rejects.toThrow('grant_types authorization_code and response_types code must be registered together');
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'client:' })).keys).toHaveLength(0);

      const client = await oauth.createClient({ redirectUris });
      await expect(oauth.updateClient(client.clientId, { responseTypes: ['token'] })).rejects.toThrow(
        'Unsupported response_type: token'
      );
      expect((await oauth.lookupClient(client.clientId))!.responseTypes).toEqual(['code']);
      // Unrelated updates don't re-run the check.
      expect((await oauth.updateClient(client.clientId, { clientName: 'Renamed' }))!.clientName).toBe('Renamed');
    });

    it('should allow listing and revoking grants', async () => {
      // Create a client
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Test Client',
        token_endpoint_auth_method: 'client_secret_basic',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      await oauthProvider.fetch(registerRequest, mockEnv, mockCtx);

      // Create a grant by going through auth flow
      const clientId = (await mockEnv.OAUTH_KV.list({ prefix: 'client:' })).keys[0].name.substring(7);
      const redirectUri = 'https://client.example.com/callback';

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      await oauthProvider.fetch(authRequest, mockEnv, mockCtx);

      // Ensure OAUTH_PROVIDER was injected
      expect(mockEnv.OAUTH_PROVIDER).not.toBeNull();

      // List grants for the user
      const grants = await mockEnv.OAUTH_PROVIDER!.listUserGrants('test-user-123');

      expect(grants.items.length).toBe(1);
      expect(grants.items[0].clientId).toBe(clientId);
      expect(grants.items[0].userId).toBe('test-user-123');
      expect(grants.items[0].metadata).toEqual({ testConsent: true });

      // Revoke the grant
      await mockEnv.OAUTH_PROVIDER!.revokeGrant(grants.items[0].id, 'test-user-123');

      // Verify grant was deleted
      const grantsAfterRevoke = await mockEnv.OAUTH_PROVIDER!.listUserGrants('test-user-123');
      expect(grantsAfterRevoke.items.length).toBe(0);
    });

    it('should allow listing, updating, and deleting clients', async () => {
      // First make a simple request to initialize the OAUTH_PROVIDER in the environment
      const initRequest = createMockRequest('https://example.com/');
      await oauthProvider.fetch(initRequest, mockEnv, mockCtx);

      // Now OAUTH_PROVIDER should be initialized
      expect(mockEnv.OAUTH_PROVIDER).not.toBeNull();

      // Create a client
      const client = await mockEnv.OAUTH_PROVIDER!.createClient({
        redirectUris: ['https://client.example.com/callback'],
        clientName: 'Test Client',
        tokenEndpointAuthMethod: 'client_secret_basic',
      });

      expect(client.clientId).toBeDefined();
      expect(client.clientSecret).toBeDefined();

      // List clients
      const clients = await mockEnv.OAUTH_PROVIDER!.listClients();
      expect(clients.items.length).toBe(1);
      expect(clients.items[0].clientId).toBe(client.clientId);

      // Update client
      const updatedClient = await mockEnv.OAUTH_PROVIDER!.updateClient(client.clientId, {
        clientName: 'Updated Client Name',
      });

      expect(updatedClient).not.toBeNull();
      expect(updatedClient!.clientName).toBe('Updated Client Name');

      // Delete client
      await mockEnv.OAUTH_PROVIDER!.deleteClient(client.clientId);

      // Verify client was deleted
      const clientsAfterDelete = await mockEnv.OAUTH_PROVIDER!.listClients();
      expect(clientsAfterDelete.items.length).toBe(0);
    });

    it('stores only explicit-method provenance and keeps it internal', async () => {
      await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const helpers = mockEnv.OAUTH_PROVIDER!;

      const defaultedClient = await helpers.createClient({
        redirectUris: ['https://defaulted.example.com/callback'],
        clientName: 'Defaulted helper client',
      });
      const explicitClient = await helpers.createClient({
        redirectUris: ['https://explicit.example.com/callback'],
        clientName: 'Explicit helper client',
        tokenEndpointAuthMethod: 'client_secret_post',
      });

      expect((defaultedClient as any).authMethodExplicit).toBeUndefined();
      expect((explicitClient as any).authMethodExplicit).toBeUndefined();
      expect(
        (await mockEnv.OAUTH_KV.get(`client:${defaultedClient.clientId}`, { type: 'json' })).authMethodExplicit
      ).toBeUndefined();
      expect(
        (await mockEnv.OAUTH_KV.get(`client:${explicitClient.clientId}`, { type: 'json' })).authMethodExplicit
      ).toBe(true);

      const updatedDefaultedClient = await helpers.updateClient(defaultedClient.clientId, {
        clientName: 'Renamed defaulted helper client',
      });
      expect((updatedDefaultedClient as any).authMethodExplicit).toBeUndefined();
      expect(
        (await mockEnv.OAUTH_KV.get(`client:${defaultedClient.clientId}`, { type: 'json' })).authMethodExplicit
      ).toBeUndefined();

      const attemptedDowngrade = await helpers.updateClient(explicitClient.clientId, {
        clientName: 'Still explicit',
        authMethodExplicit: false,
      } as any);
      expect((attemptedDowngrade as any).authMethodExplicit).toBeUndefined();
      expect(
        (await mockEnv.OAUTH_KV.get(`client:${explicitClient.clientId}`, { type: 'json' })).authMethodExplicit
      ).toBe(true);

      const postResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'authorization_code',
            code: 'invalid-code',
            client_id: defaultedClient.clientId,
            client_secret: defaultedClient.clientSecret!,
          }).toString()
        ),
        mockEnv,
        mockCtx
      );
      expect(postResponse.status).toBe(400);
      expect(await postResponse.json<any>()).toMatchObject({ error: 'invalid_grant' });

      const listed = await helpers.listClients();
      expect(listed.items).toHaveLength(2);
      expect(listed.items.every((client) => (client as any).authMethodExplicit === undefined)).toBe(true);
      expect(((await helpers.lookupClient(defaultedClient.clientId)) as any).authMethodExplicit).toBeUndefined();

      const legacyClientId = 'unversioned-helper-client';
      await mockEnv.OAUTH_KV.put(
        `client:${legacyClientId}`,
        JSON.stringify({
          clientId: legacyClientId,
          clientSecret: 'pre-hashed-secret',
          redirectUris: ['https://legacy.example.com/callback'],
          clientName: 'Unversioned client',
          tokenEndpointAuthMethod: 'client_secret_basic',
        })
      );

      const unrelatedUpdate = await helpers.updateClient(legacyClientId, { clientName: 'Renamed unversioned client' });
      expect((unrelatedUpdate as any).authMethodExplicit).toBeUndefined();
      expect(
        (await mockEnv.OAUTH_KV.get(`client:${legacyClientId}`, { type: 'json' })).authMethodExplicit
      ).toBeUndefined();

      const explicitUpdate = await helpers.updateClient(legacyClientId, {
        tokenEndpointAuthMethod: 'client_secret_basic',
      });
      expect((explicitUpdate as any).authMethodExplicit).toBeUndefined();
      expect((await mockEnv.OAUTH_KV.get(`client:${legacyClientId}`, { type: 'json' })).authMethodExplicit).toBe(true);
    });
  });

  describe('External Token Resolution', () => {
    it('should thread the provider Env type through resolveExternalToken', async () => {
      type ResolverEnv = TestEnv & { TOKEN_ISSUER: string };
      const resolverEnv: ResolverEnv = {
        ...createMockEnv(),
        TOKEN_ISSUER: 'https://issuer.example.com',
      };
      class ResolverApiHandler extends WorkerEntrypoint<ResolverEnv> {
        fetch() {
          return new Response('ok');
        }
      }
      const provider = new OAuthProvider<ResolverEnv>({
        apiRoute: ['/api/'],
        apiHandler: ResolverApiHandler,
        defaultHandler: { fetch: () => new Response('default') },
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async ({ env }) => {
          expectTypeOf(env).toEqualTypeOf<ResolverEnv>();
          expect(env.TOKEN_ISSUER).toBe('https://issuer.example.com');
          return { props: { source: env.TOKEN_ISSUER }, audience: TEST_RESOURCE };
        },
      });

      const response = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer typed-external-token',
        }),
        resolverEnv,
        mockCtx
      );

      expect(response.status).toBe(200);
    });

    it('should reject unknown tokens when no resolveExternalToken callback is provided', async () => {
      // Create a provider without external token resolution
      const providerWithoutExternalValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        // Intentionally no resolveExternalToken callback
      });

      // Try to access API with an unknown token format
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-token-from-another-service',
      });

      const apiResponse = await providerWithoutExternalValidation.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      const error = await apiResponse.json<any>();
      expect(error.error).toBe('invalid_token');
      expect(error.error_description).toBe('Invalid access token');
    });

    it('should successfully resolve external tokens and set props correctly', async () => {
      // Mock external token validation calls
      const externalTokenCalls: any[] = [];

      // Create a provider with external token resolution
      const providerWithExternalValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          // Record the call for verification
          externalTokenCalls.push({
            token: input.token,
            requestUrl: input.request.url,
            hasEnv: !!input.env,
          });

          // Simulate successful external token validation
          if (input.token === 'external-valid-token') {
            return {
              audience: TEST_RESOURCE,
              props: {
                userId: 'external-user-456',
                username: 'ExternalUser',
                source: 'external-oauth-server',
                permissions: ['read', 'write'],
              },
            };
          }

          // Return null for invalid tokens
          return null;
        },
      });

      // Try to access API with a valid external token
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-valid-token',
      });

      const apiResponse = await providerWithExternalValidation.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(200);
      const responseData = await apiResponse.json<any>();
      expect(responseData.success).toBe(true);
      expect(responseData.user).toEqual({
        userId: 'external-user-456',
        username: 'ExternalUser',
        source: 'external-oauth-server',
        permissions: ['read', 'write'],
      });

      // Verify the external token callback was called correctly
      expect(externalTokenCalls.length).toBe(1);
      expect(externalTokenCalls[0].token).toBe('external-valid-token');
      expect(externalTokenCalls[0].requestUrl).toBe('https://example.com/api/test');
      expect(externalTokenCalls[0].hasEnv).toBe(true);
    });

    it('should reject external tokens when callback returns null', async () => {
      // Mock external token validation calls
      const externalTokenCalls: any[] = [];

      // Create a provider with external token resolution that fails
      const providerWithFailingValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          externalTokenCalls.push({ token: input.token });

          // Simulate failed validation by returning null
          return null;
        },
      });

      // Try to access API with an invalid external token
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer invalid-external-token',
      });

      const apiResponse = await providerWithFailingValidation.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(401);
      const error = await apiResponse.json<any>();
      expect(error.error).toBe('invalid_token');
      expect(error.error_description).toBe('Invalid access token');

      // Verify the external token callback was called
      expect(externalTokenCalls.length).toBe(1);
      expect(externalTokenCalls[0].token).toBe('invalid-external-token');
    });

    it('should convert ExternalTokenError from external validation into a structured invalid_token response', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw new ExternalTokenError('invalid_token', {
            description: 'external token expired',
            statusCode: 401,
          });
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer expired-external-token',
      });

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(401);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      expect(response.headers.get('WWW-Authenticate')).toBe(
        'Bearer realm="OAuth", resource_metadata="https://example.com/.well-known/oauth-protected-resource", error="invalid_token"'
      );
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_token',
        error_description: 'external token expired',
      });
    });

    it('should convert insufficient_scope from external validation into a structured 403 response', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: {
          scopes_supported: ['baseline:read', 'offline_access'],
        },
        resolveExternalToken: async () => {
          throw new ExternalTokenError('insufficient_scope', {
            description: 'Account Resources: Read is required',
            statusCode: 403,
            headers: { 'X-Trace-Id': 'trace-123' },
            requiredScopes: ['account:read', 'offline_access', 'profile:read', 'account:read'],
          });
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer under-scoped-external-token',
      });

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(403);
      expect(response.headers.get('X-Trace-Id')).toBe('trace-123');
      expect(response.headers.get('WWW-Authenticate')).toBe(
        'Bearer realm="OAuth", resource_metadata="https://example.com/.well-known/oauth-protected-resource", error="insufficient_scope", scope="account:read profile:read"'
      );
      expect(response.headers.get('WWW-Authenticate')).not.toContain('baseline:read');
      expect(response.headers.get('WWW-Authenticate')).not.toContain('offline_access');
      await expect(response.json()).resolves.toEqual({
        error: 'insufficient_scope',
        error_description: 'Account Resources: Read is required',
      });
    });

    it.each<{
      code: OAuthTokenErrorCode;
      description: string;
      status: number;
      headers: Record<string, string>;
    }>([
      {
        code: 'temporarily_unavailable',
        description: 'external authorization server rate limited',
        status: 429,
        headers: { 'Retry-After': '17' },
      },
      {
        code: 'server_error',
        description: 'external authorization server unavailable',
        status: 502,
        headers: { 'X-Upstream-Status': '503' },
      },
    ])(
      'should preserve a structured $status external validation failure',
      async ({ code, description, status, headers }) => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: testDefaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          resolveExternalToken: async () => {
            throw new ExternalTokenError(code, { description, statusCode: status, headers });
          },
        });
        const request = createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: 'Bearer unavailable-external-token',
        });

        const response = await provider.fetch(request, mockEnv, mockCtx);

        expect(response.status).toBe(status);
        for (const [name, value] of Object.entries(headers)) {
          expect(response.headers.get(name)).toBe(value);
        }
        expect(response.headers.get('WWW-Authenticate')).toBeNull();
        await expect(response.json()).resolves.toEqual({
          error: code,
          error_description: description,
        });
      }
    );

    it('should reject invalid requiredScopes before constructing a challenge', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw new ExternalTokenError('insufficient_scope', {
            description: 'invalid scope configuration',
            statusCode: 403,
            requiredScopes: ['scope with spaces'],
          });
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-token',
      });

      await expect(provider.fetch(request, mockEnv, mockCtx)).rejects.toThrow(
        'ExternalTokenError requiredScopes must contain valid OAuth scope tokens'
      );
    });

    it('should preserve a caller-supplied WWW-Authenticate challenge', async () => {
      const challenge = 'Bearer realm="external", error="invalid_token"';
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw new ExternalTokenError('invalid_token', {
            description: 'external token rejected',
            statusCode: 401,
            headers: { 'www-authenticate': challenge },
            requiredScopes: ['ignored because the caller supplied the complete challenge'],
          });
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer rejected-external-token',
      });

      const response = await provider.fetch(request, mockEnv, mockCtx);

      expect(response.headers.get('WWW-Authenticate')).toBe(challenge);
    });

    it('should preserve the old behavior for OAuthError from external validation', async () => {
      const error = new OAuthError('invalid_token', {
        description: 'shared OAuth helper failure',
        statusCode: 401,
      });
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw error;
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-token',
      });

      await expect(provider.fetch(request, mockEnv, mockCtx)).rejects.toBe(error);
    });

    it('should rethrow ordinary failures from external validation', async () => {
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw new Error('external validator bug');
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-token',
      });

      await expect(provider.fetch(request, mockEnv, mockCtx)).rejects.toThrow('external validator bug');
    });

    it('should not convert an app-local ExternalTokenError class', async () => {
      class LocalExternalTokenError extends Error {
        name = 'ExternalTokenError';
      }
      const error = new LocalExternalTokenError('local upstream failure');
      const provider = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resolveExternalToken: async () => {
          throw error;
        },
      });
      const request = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer external-token',
      });

      await expect(provider.fetch(request, mockEnv, mockCtx)).rejects.toBe(error);
    });

    it('should prioritize internal tokens over external validation', async () => {
      // Mock external token validation to track if it's called
      const externalTokenCalls: any[] = [];

      // Create a provider with external token resolution
      const providerWithExternalValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          externalTokenCalls.push({ token: input.token });
          return {
            audience: TEST_RESOURCE,
            props: { source: 'external', shouldNeverSeeThis: true },
          };
        },
      });

      // First, create a valid internal token through normal OAuth flow
      const clientData = {
        redirect_uris: ['https://client.example.com/callback'],
        client_name: 'Internal Token Test',
        token_endpoint_auth_method: 'client_secret_post',
      };

      const registerRequest = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const registerResponse = await providerWithExternalValidation.fetch(registerRequest, mockEnv, mockCtx);
      const client = await registerResponse.json<any>();
      const clientId = client.client_id;
      const clientSecret = client.client_secret;
      const redirectUri = 'https://client.example.com/callback';

      // Get auth code
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read%20write&state=xyz123`
      );

      const authResponse = await providerWithExternalValidation.fetch(authRequest, mockEnv, mockCtx);
      const location = authResponse.headers.get('Location')!;
      const code = new URL(location).searchParams.get('code')!;

      // Exchange for tokens
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      const tokenResponse = await providerWithExternalValidation.fetch(tokenRequest, mockEnv, mockCtx);
      const tokens = await tokenResponse.json<any>();
      const internalAccessToken = tokens.access_token;

      // Now use the internal token - should NOT call external validation
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${internalAccessToken}`,
      });

      const apiResponse = await providerWithExternalValidation.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(200);
      const responseData = await apiResponse.json<any>();
      expect(responseData.user).toEqual({
        userId: 'test-user-123',
        username: 'TestUser',
      });

      // Verify external validation was NOT called for internal token
      expect(externalTokenCalls.length).toBe(0);
    });

    it('should handle external tokens that use the same format as internal tokens', async () => {
      // Mock external token validation
      const externalTokenCalls: any[] = [];

      const providerWithExternalValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          externalTokenCalls.push({ token: input.token });

          // Even if token looks like internal format, treat it as external
          if (input.token === 'user123:grant456:secret789') {
            return {
              audience: TEST_RESOURCE,
              props: {
                userId: 'external-user-from-mimicked-token',
                source: 'external-service',
              },
            };
          }

          return null;
        },
      });

      // Use a token that mimics internal format but doesn't exist in KV
      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer user123:grant456:secret789',
      });

      const apiResponse = await providerWithExternalValidation.fetch(apiRequest, mockEnv, mockCtx);

      expect(apiResponse.status).toBe(200);
      const responseData = await apiResponse.json<any>();
      expect(responseData.user).toEqual({
        userId: 'external-user-from-mimicked-token',
        source: 'external-service',
      });

      // Verify external validation was called
      expect(externalTokenCalls.length).toBe(1);
      expect(externalTokenCalls[0].token).toBe('user123:grant456:secret789');
    });

    it('should call external validation for non-internal token formats', async () => {
      const externalTokenCalls: any[] = [];

      const providerWithExternalValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          externalTokenCalls.push({ token: input.token });

          // Handle JWT-like tokens
          if (input.token.startsWith('eyJ')) {
            return {
              audience: TEST_RESOURCE,
              props: {
                userId: 'jwt-user',
                tokenType: 'jwt',
                issuer: 'external-auth-server',
              },
            };
          }

          // Handle simple bearer tokens
          if (input.token === 'simple-bearer-token') {
            return {
              audience: TEST_RESOURCE,
              props: {
                userId: 'bearer-user',
                tokenType: 'bearer',
              },
            };
          }

          return null;
        },
      });

      // Test JWT-like token
      const jwtRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.mock.token',
      });

      const jwtResponse = await providerWithExternalValidation.fetch(jwtRequest, mockEnv, mockCtx);
      expect(jwtResponse.status).toBe(200);
      const jwtData = await jwtResponse.json<any>();
      expect(jwtData.user.tokenType).toBe('jwt');
      expect(jwtData.user.issuer).toBe('external-auth-server');

      // Test simple bearer token
      const bearerRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer simple-bearer-token',
      });

      const bearerResponse = await providerWithExternalValidation.fetch(bearerRequest, mockEnv, mockCtx);
      expect(bearerResponse.status).toBe(200);
      const bearerData = await bearerResponse.json<any>();
      expect(bearerData.user.tokenType).toBe('bearer');

      // Verify both external validations were called
      expect(externalTokenCalls.length).toBe(2);
      expect(externalTokenCalls[0].token).toBe('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.mock.token');
      expect(externalTokenCalls[1].token).toBe('simple-bearer-token');
    });

    it('should handle async external token validation properly', async () => {
      const externalTokenCalls: any[] = [];

      const providerWithAsyncValidation = new OAuthProvider({
        apiRoute: ['/api/'],
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        scopesSupported: ['read', 'write'],
        resolveExternalToken: async (input) => {
          externalTokenCalls.push({ token: input.token, startTime: Date.now() });

          // Simulate async work (e.g., calling external API)
          await new Promise((resolve) => setTimeout(resolve, 15));

          if (input.token === 'async-valid-token') {
            return {
              audience: TEST_RESOURCE,
              props: {
                userId: 'async-user',
                validatedAt: new Date().toISOString(),
                asyncValidation: true,
              },
            };
          }

          return null;
        },
      });

      const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: 'Bearer async-valid-token',
      });

      const startTime = Date.now();
      const apiResponse = await providerWithAsyncValidation.fetch(apiRequest, mockEnv, mockCtx);
      const endTime = Date.now();

      expect(apiResponse.status).toBe(200);
      const responseData = await apiResponse.json<any>();
      expect(responseData.user.asyncValidation).toBe(true);
      expect(responseData.user.validatedAt).toBeDefined();

      // Verify async call was made
      expect(externalTokenCalls.length).toBe(1);
      expect(endTime - startTime).toBeGreaterThanOrEqual(10); // Should take at least 10ms due to setTimeout
    });
  });

  describe('Token Revocation', () => {
    let clientId: string;
    let clientSecret: string;
    let redirectUri: string;

    beforeEach(async () => {
      redirectUri = 'https://client.example.com/callback';

      const clientResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          {
            'Content-Type': 'application/json',
          },
          JSON.stringify({
            redirect_uris: [redirectUri],
            client_name: 'Test Client for Revocation',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );

      expect(clientResponse.status).toBe(201);
      const client = await clientResponse.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    });

    async function issueTokens() {
      const authUrl = new URL('https://example.com/authorize');
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', clientId);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', 'read');
      authUrl.searchParams.set('state', 'test-state');

      const authResponse = await oauthProvider.fetch(createMockRequest(authUrl.toString()), mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const tokenResponse = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          `grant_type=authorization_code&code=${encodeURIComponent(code)}&redirect_uri=${encodeURIComponent(redirectUri)}`
        ),
        mockEnv,
        mockCtx
      );

      expect(tokenResponse.status).toBe(200);
      return tokenResponse.json<any>();
    }

    async function registerOtherClient() {
      const otherClientRes = await oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://other.example.com/callback'],
            client_name: 'Other Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        mockEnv,
        mockCtx
      );

      expect(otherClientRes.status).toBe(201);
      return otherClientRes.json<any>();
    }

    async function revokeAs(
      token: string,
      client: { client_id: string; client_secret: string },
      tokenTypeHint?: string
    ): Promise<Response> {
      const body = new URLSearchParams({ token });
      if (tokenTypeHint) {
        body.set('token_type_hint', tokenTypeHint);
      }

      return oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`,
          },
          body.toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function callApi(accessToken: string): Promise<Response> {
      return oauthProvider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${accessToken}`,
        }),
        mockEnv,
        mockCtx
      );
    }

    async function refreshWith(refreshToken: string): Promise<Response> {
      return oauthProvider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          `grant_type=refresh_token&refresh_token=${encodeURIComponent(refreshToken)}`
        ),
        mockEnv,
        mockCtx
      );
    }

    it('should connect revokeGrant to token endpoint', async () => {
      const tokens = await issueTokens();

      const revokeResponse = await revokeAs(tokens.access_token, { client_id: clientId, client_secret: clientSecret });
      expect(revokeResponse.status).toBe(200);
      expect(await revokeResponse.text()).not.toContain('unsupported_grant_type');

      expect((await callApi(tokens.access_token)).status).toBe(401);

      const refreshResponse = await refreshWith(tokens.refresh_token);
      expect(refreshResponse.status).toBe(200);
      const newTokens = await refreshResponse.json<any>();
      expect(newTokens.access_token).toBeDefined();
      expect(newTokens.refresh_token).toBeDefined();
    });

    it('should not revoke access tokens belonging to a different client (RFC 7009 §2.1)', async () => {
      const tokens = await issueTokens();
      const otherClient = await registerOtherClient();

      const revokeResponse = await revokeAs(tokens.access_token, otherClient);
      expect(revokeResponse.status).toBe(200);

      expect((await callApi(tokens.access_token)).status).toBe(200);
    });

    it('should verify legacy access-token ownership from the backing grant', async () => {
      const tokens = await issueTokens();
      const [userId, grantId] = tokens.access_token.split(':');
      const tokenList = await mockEnv.OAUTH_KV.list({ prefix: `token:${userId}:${grantId}:` });
      expect(tokenList.keys.length).toBe(1);

      const tokenKey = tokenList.keys[0].name;
      const tokenData = (await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token | null;
      expect(tokenData).not.toBeNull();
      delete (tokenData as Partial<Token>).grant;
      await mockEnv.OAUTH_KV.put(tokenKey, JSON.stringify(tokenData));

      const otherClient = await registerOtherClient();
      const wrongClientRevokeResponse = await revokeAs(tokens.access_token, otherClient);
      expect(wrongClientRevokeResponse.status).toBe(200);
      expect(await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })).not.toBeNull();

      const revokeResponse = await revokeAs(tokens.access_token, { client_id: clientId, client_secret: clientSecret });
      expect(revokeResponse.status).toBe(200);

      expect(await mockEnv.OAUTH_KV.get(tokenKey, { type: 'json' })).toBeNull();
    });

    it('should revoke a refresh token grant when token_type_hint is refresh_token', async () => {
      const tokens = await issueTokens();

      const revokeResponse = await revokeAs(
        tokens.refresh_token,
        { client_id: clientId, client_secret: clientSecret },
        'refresh_token'
      );
      expect(revokeResponse.status).toBe(200);

      expect((await callApi(tokens.access_token)).status).toBe(401);
      expect((await refreshWith(tokens.refresh_token)).status).toBe(400);
    });

    it('should still find a refresh token when token_type_hint is wrong', async () => {
      const tokens = await issueTokens();

      const revokeResponse = await revokeAs(
        tokens.refresh_token,
        { client_id: clientId, client_secret: clientSecret },
        'access_token'
      );
      expect(revokeResponse.status).toBe(200);

      expect((await callApi(tokens.access_token)).status).toBe(401);
      expect((await refreshWith(tokens.refresh_token)).status).toBe(400);
    });

    it('should not revoke refresh tokens belonging to a different client (RFC 7009 §2.1)', async () => {
      const tokens = await issueTokens();
      const otherClient = await registerOtherClient();

      const revokeResponse = await revokeAs(tokens.refresh_token, otherClient, 'refresh_token');
      expect(revokeResponse.status).toBe(200);

      expect((await callApi(tokens.access_token)).status).toBe(200);
      expect((await refreshWith(tokens.refresh_token)).status).toBe(200);
    });
  });

  describe('RFC 8252 Loopback Redirect URI Port Flexibility', () => {
    let clientId: string;
    let clientSecret: string;

    // Helper to register a client with given redirect URIs
    async function registerClient(redirectUris: string[], authMethod = 'client_secret_post') {
      const clientData = {
        redirect_uris: redirectUris,
        client_name: 'Loopback Test Client',
        token_endpoint_auth_method: authMethod,
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    }

    // Helper to make an authorization request
    async function makeAuthRequest(redirectUri: string) {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=xyz123`
      );
      return oauthProvider.fetch(authRequest, mockEnv, mockCtx);
    }

    // Helper to extract auth code from redirect response
    function extractCode(response: Response): string {
      const location = response.headers.get('Location')!;
      const url = new URL(location);
      return url.searchParams.get('code')!;
    }

    // Helper to exchange auth code for tokens
    async function exchangeCode(code: string, redirectUri: string) {
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      return oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
    }

    describe('should allow different ports for loopback redirect URIs', () => {
      it('should accept 127.0.0.1 with different port than registered', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with no port when registered has port', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with port when registered has no port', async () => {
        await registerClient(['http://127.0.0.1/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept IPv6 loopback [::1] with different port', async () => {
        await registerClient(['http://[::1]:8080/callback']);
        const response = await makeAuthRequest('http://[::1]:43210/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with same port (exact match still works)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:8080/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept loopback in the full 127.x.x.x range', async () => {
        await registerClient(['http://127.255.255.255:8080/callback']);
        const response = await makeAuthRequest('http://127.255.255.255:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with different port than registered', async () => {
        await registerClient(['http://localhost:8080/callback']);
        const response = await makeAuthRequest('http://localhost:52431/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with no port when registered has port', async () => {
        await registerClient(['http://localhost:8080/callback']);
        const response = await makeAuthRequest('http://localhost/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with port when registered has no port', async () => {
        await registerClient(['http://localhost/callback']);
        const response = await makeAuthRequest('http://localhost:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });
    });

    describe('should reject loopback URIs when non-port components differ', () => {
      it('should reject loopback with different path', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.1:8080/evil')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback with different scheme (http vs https)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('https://127.0.0.1:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback with different hostname (127.0.0.1 vs 127.0.0.2)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.2:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback IPv4 vs IPv6 mismatch', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://[::1]:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject localhost vs IPv4 loopback hostname mismatch', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://localhost:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject IPv4 loopback when only localhost is registered', async () => {
        await registerClient(['http://localhost:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.1:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject localhost with different path', async () => {
        await registerClient(['http://localhost:8080/callback']);
        await expect(makeAuthRequest('http://localhost:9999/evil')).rejects.toThrow('Invalid redirect URI');
      });
    });

    describe('should preserve exact match for non-loopback URIs', () => {
      it('should reject non-loopback with different port', async () => {
        await registerClient(['https://example.com:8080/callback']);
        await expect(makeAuthRequest('https://example.com:9090/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should accept non-loopback with exact match', async () => {
        await registerClient(['https://example.com/callback']);
        const response = await makeAuthRequest('https://example.com/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });
    });

    describe('should validate loopback redirect URI in token exchange', () => {
      it('should accept token exchange with the ephemeral loopback port the authorization request used', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // RFC 8252 §7.3: any port matches the registered loopback URI.
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // OAuth 2.1 §4.1.3: the token request repeats the same redirect_uri.
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
      });

      it('should accept token exchange with the ephemeral localhost port the authorization request used', async () => {
        await registerClient(['http://localhost:8080/callback']);

        const authResponse = await makeAuthRequest('http://localhost:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        const tokenResponse = await exchangeCode(code, 'http://localhost:52431/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
      });

      it('should reject token exchange with a loopback port other than the authorization request used', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // The port is registered-compatible but not the one the code was delivered to.
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:33333/callback');
        expect(tokenResponse.status).toBe(400);
        await expect(tokenResponse.json()).resolves.toMatchObject({
          error: 'invalid_grant',
          error_description: 'redirect_uri does not match the authorization request',
        });
      });

      it('should reject token exchange with non-matching loopback path', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Authorize with valid loopback
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // Exchange with different path
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/evil');
        expect(tokenResponse.status).toBe(400);
        const error = await tokenResponse.json<any>();
        expect(error.error).toBe('invalid_grant');
      });
    });

    describe('should validate loopback redirect URI in completeAuthorization', () => {
      it('should reject completeAuthorization with tampered non-loopback redirect URI', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Get helpers
        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        // Parse a valid auth request
        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://127.0.0.1:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        // Tamper with redirect URI to a non-loopback address
        const tamperedRequest = { ...oauthReqInfo, redirectUri: 'https://attacker.com/callback' };

        await expect(
          helpers.completeAuthorization({
            request: tamperedRequest,
            userId: 'test-user-123',
            metadata: {},
            scope: tamperedRequest.scope,
            props: {},
          })
        ).rejects.toThrow('Invalid redirect URI');
      });

      it('should accept completeAuthorization with valid loopback different port', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Get helpers
        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        // Parse auth request with different port
        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://127.0.0.1:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        // Should succeed - loopback with different port
        const result = await helpers.completeAuthorization({
          request: oauthReqInfo,
          userId: 'test-user-123',
          metadata: {},
          scope: oauthReqInfo.scope,
          props: {},
        });

        expect(result.redirectTo).toContain('http://127.0.0.1:52431/callback');
        expect(result.redirectTo).toContain('code=');
      });

      it('should accept completeAuthorization with valid localhost different port', async () => {
        await registerClient(['http://localhost:8080/callback']);

        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://localhost:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        const result = await helpers.completeAuthorization({
          request: oauthReqInfo,
          userId: 'test-user-123',
          metadata: {},
          scope: oauthReqInfo.scope,
          props: {},
        });

        expect(result.redirectTo).toContain('http://localhost:52431/callback');
        expect(result.redirectTo).toContain('code=');
      });
    });

    describe('full end-to-end flow with loopback ephemeral ports', () => {
      it('should complete full auth code flow with different loopback ports at each stage', async () => {
        // Register with one port
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Authorize with an ephemeral port (simulating native app)
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);

        const location = authResponse.headers.get('Location')!;
        // Verify the redirect goes to the ephemeral port, not the registered one
        expect(location).toContain('http://127.0.0.1:52431/callback');
        const code = extractCode(authResponse);

        // Exchange code with the same ephemeral port used during authorization
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/callback');
        expect(tokenResponse.status).toBe(200);

        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
        expect(tokens.token_type).toBe('bearer');

        // Use the access token to access a protected API
        const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${tokens.access_token}`,
        });
        const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);
        expect(apiResponse.status).toBe(200);
      });

      it('should complete full flow with IPv6 loopback', async () => {
        await registerClient(['http://[::1]:3000/callback']);

        // Authorize with different port
        const authResponse = await makeAuthRequest('http://[::1]:48721/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // Exchange with the port used during auth
        const tokenResponse = await exchangeCode(code, 'http://[::1]:48721/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
      });

      it('should complete full flow with localhost', async () => {
        await registerClient(['http://localhost:3000/callback']);

        const authResponse = await makeAuthRequest('http://localhost:48721/callback');
        expect(authResponse.status).toBe(302);
        const location = authResponse.headers.get('Location')!;
        expect(location).toContain('http://localhost:48721/callback');
        const code = extractCode(authResponse);

        const tokenResponse = await exchangeCode(code, 'http://localhost:48721/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
      });
    });

    describe('multiple registered redirect URIs with loopback', () => {
      it('should match correct loopback URI from multiple registered URIs', async () => {
        await registerClient([
          'https://example.com/callback',
          'http://127.0.0.1:8080/callback',
          'http://127.0.0.1:8080/other-callback',
        ]);

        // Should match the second registered URI (loopback with port flexibility)
        const response = await makeAuthRequest('http://127.0.0.1:55555/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should still reject when no registered URI matches loopback criteria', async () => {
        await registerClient(['https://example.com/callback', 'http://127.0.0.1:8080/other-path']);

        // Different path, should not match any registered URI
        await expect(makeAuthRequest('http://127.0.0.1:55555/callback')).rejects.toThrow('Invalid redirect URI');
      });
    });
  });

  /**
   * Issue #34: Re-authorization stale props / infinite loop
   *
   * When a user re-authorizes, the old grant persists with stale props.
   * If the MCP client still holds the old refresh token, it continues to use
   * the old grant with outdated props, creating an infinite re-auth loop.
   */
  describe('Re-authorization Grant Revocation (Issue #34)', () => {
    let reAuthEnv: { OAUTH_KV: MockKV; OAUTH_PROVIDER: OAuthHelpers | null };
    let reAuthCtx: MockExecutionContext;
    let propsFromAuthorize: Record<string, any>;

    // --- Helpers for the OAuth dance ---

    async function registerClient(
      provider: OAuthProvider<TestEnv>,
      env: any,
      ctx: MockExecutionContext
    ): Promise<{ clientId: string; clientSecret: string }> {
      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({
            redirect_uris: ['https://client.example.com/callback'],
            client_name: 'MCP Test Client',
            token_endpoint_auth_method: 'client_secret_basic',
          })
        ),
        env,
        ctx
      );
      const client = await response.json<any>();
      return { clientId: client.client_id, clientSecret: client.client_secret };
    }

    async function authorizeAndGetCode(
      provider: OAuthProvider<TestEnv>,
      env: any,
      ctx: MockExecutionContext,
      clientId: string
    ): Promise<string> {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}` +
          `&scope=${encodeURIComponent('read write')}&state=test-state`
      );
      const response = await provider.fetch(authRequest, env, ctx);
      const location = response.headers.get('Location')!;
      return new URL(location).searchParams.get('code')!;
    }

    async function exchangeCodeForTokens(
      provider: OAuthProvider<TestEnv>,
      env: any,
      ctx: MockExecutionContext,
      code: string,
      clientId: string,
      clientSecret: string
    ): Promise<{ access_token: string; refresh_token: string }> {
      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          },
          `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}`
        ),
        env,
        ctx
      );
      return response.json<any>();
    }

    async function refreshTokens(
      provider: OAuthProvider<TestEnv>,
      env: any,
      ctx: MockExecutionContext,
      refreshToken: string,
      clientId: string,
      clientSecret: string
    ): Promise<{ status: number; body: any; error?: string }> {
      try {
        const response = await provider.fetch(
          createMockRequest(
            'https://example.com/oauth/token',
            'POST',
            {
              'Content-Type': 'application/x-www-form-urlencoded',
              Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
            },
            `grant_type=refresh_token&refresh_token=${refreshToken}`
          ),
          env,
          ctx
        );
        return { status: response.status, body: await response.json<any>() };
      } catch (err: any) {
        return { status: 400, body: null, error: err.message };
      }
    }

    async function callApi(
      provider: OAuthProvider<TestEnv>,
      env: any,
      ctx: MockExecutionContext,
      accessToken: string
    ): Promise<{ status: number; body: any }> {
      const response = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${accessToken}`,
        }),
        env,
        ctx
      );
      return { status: response.status, body: await response.json<any>() };
    }

    function createDefaultHandlerNoRevoke(getProps: () => Record<string, any>) {
      return {
        async fetch(request: Request, env: any, _ctx: ExecutionContext) {
          const url = new URL(request.url);
          if (url.pathname === '/authorize') {
            const oauthReqInfo = await env.OAUTH_PROVIDER.parseAuthRequest(request);
            const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
              request: oauthReqInfo,
              userId: 'user-1',
              metadata: {},
              scope: oauthReqInfo.scope,
              props: getProps(),
              revokeExistingGrants: false,
            });
            return Response.redirect(redirectTo, 302);
          }
          return new Response('OK', { status: 200 });
        },
      };
    }

    function createDefaultHandlerWithRevoke(
      getProps: () => Record<string, any>,
      extraOptions: Record<string, any> = {}
    ) {
      return {
        async fetch(request: Request, env: any, _ctx: ExecutionContext) {
          const url = new URL(request.url);
          if (url.pathname === '/authorize') {
            const oauthReqInfo = await env.OAUTH_PROVIDER.parseAuthRequest(request);
            const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
              request: oauthReqInfo,
              userId: 'user-1',
              metadata: {},
              scope: oauthReqInfo.scope,
              props: getProps(),
              ...extraOptions,
            });
            return Response.redirect(redirectTo, 302);
          }
          return new Response('OK', { status: 200 });
        },
      };
    }

    beforeEach(() => {
      vi.resetAllMocks();
      reAuthEnv = { OAUTH_KV: new MockKV(), OAUTH_PROVIDER: null };
      reAuthCtx = new MockExecutionContext();
      propsFromAuthorize = { upstreamToken: 'token-v1', version: 1 };
    });

    afterEach(() => {
      reAuthEnv.OAUTH_KV.clear();
    });

    describe('WITHOUT revokeExistingGrants (opt-out / the bug)', () => {
      it('should demonstrate that re-authorization creates a second grant while old grant persists', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerNoRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });

        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);

        // --- First authorization: props v1 ---
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens1 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        // Verify props v1 are served
        const api1 = await callApi(provider, reAuthEnv, reAuthCtx, tokens1.access_token);
        expect(api1.status).toBe(200);
        expect(api1.body.user.upstreamToken).toBe('token-v1');

        // --- Simulate upstream token change ---
        propsFromAuthorize = { upstreamToken: 'token-v2', version: 2 };

        // --- Second authorization (re-auth): props v2 ---
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens2 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        // New tokens have correct props v2
        const api2 = await callApi(provider, reAuthEnv, reAuthCtx, tokens2.access_token);
        expect(api2.status).toBe(200);
        expect(api2.body.user.upstreamToken).toBe('token-v2');

        // BUG: Old tokens STILL WORK with stale props v1!
        const apiOld = await callApi(provider, reAuthEnv, reAuthCtx, tokens1.access_token);
        expect(apiOld.status).toBe(200);
        expect(apiOld.body.user.upstreamToken).toBe('token-v1'); // stale!

        // BUG: Old refresh token STILL WORKS - client can keep getting stale v1 tokens
        const refreshOld = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens1.refresh_token,
          clientId,
          clientSecret
        );
        expect(refreshOld.status).toBe(200); // This is the root cause of infinite loops

        // Verify there are now TWO grants for the same user+client
        const grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(2);
        expect(grants.items.every((g: any) => g.clientId === clientId)).toBe(true);
      });

      it('should demonstrate the infinite re-auth loop scenario', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerNoRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
          tokenExchangeCallback: async (options) => {
            if (options.grantType === 'refresh_token') {
              if (options.props.upstreamToken === 'token-v1-expired') {
                throw new Error(
                  JSON.stringify({
                    error: 'invalid_grant',
                    error_description: 'upstream token expired',
                  })
                );
              }
            }
            return undefined;
          },
        });

        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);

        // First auth with a token that will expire
        propsFromAuthorize = { upstreamToken: 'token-v1-expired', version: 1 };
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens1 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        // Simulate upstream token expiry - refresh should fail with invalid_grant
        const refresh1 = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens1.refresh_token,
          clientId,
          clientSecret
        );
        expect(refresh1.status).toBe(400);
        expect(refresh1.error).toContain('invalid_grant');

        // Client goes through re-auth with fresh props
        propsFromAuthorize = { upstreamToken: 'token-v2-fresh', version: 2 };
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        // THE BUG: Old grant still exists — two grants for the same user+client
        const grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(2);
      });
    });

    describe('WITH revokeExistingGrants (the fix)', () => {
      it('should revoke old grants on re-authorization so stale tokens are invalidated', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });

        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);

        // --- First authorization: props v1 ---
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens1 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        // Verify first auth works
        const api1 = await callApi(provider, reAuthEnv, reAuthCtx, tokens1.access_token);
        expect(api1.status).toBe(200);
        expect(api1.body.user.upstreamToken).toBe('token-v1');

        // --- Simulate upstream token change ---
        propsFromAuthorize = { upstreamToken: 'token-v2', version: 2 };

        // --- Re-authorize with revokeExistingGrants: true ---
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens2 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        // New tokens have correct props v2
        const api2 = await callApi(provider, reAuthEnv, reAuthCtx, tokens2.access_token);
        expect(api2.status).toBe(200);
        expect(api2.body.user.upstreamToken).toBe('token-v2');

        // FIX: Old access token should now be INVALID (grant was revoked)
        const apiOld = await callApi(provider, reAuthEnv, reAuthCtx, tokens1.access_token);
        expect(apiOld.status).toBe(401);

        // FIX: Old refresh token should also be INVALID
        const refreshOld = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens1.refresh_token,
          clientId,
          clientSecret
        );
        expect(refreshOld.status).toBe(400);

        // FIX: Only ONE grant should exist for this user+client
        const grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(1);
        expect(grants.items[0].clientId).toBe(clientId);
      });

      it('should break the infinite re-auth loop', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
          tokenExchangeCallback: async (options) => {
            if (options.grantType === 'refresh_token') {
              if (options.props.upstreamToken === 'token-v1-expired') {
                throw new Error(
                  JSON.stringify({
                    error: 'invalid_grant',
                    error_description: 'upstream token expired',
                  })
                );
              }
            }
            return undefined;
          },
        });

        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);

        // First auth with token that will expire
        propsFromAuthorize = { upstreamToken: 'token-v1-expired', version: 1 };
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens1 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        // Refresh fails because upstream token is expired
        const refresh1 = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens1.refresh_token,
          clientId,
          clientSecret
        );
        expect(refresh1.status).toBe(400);
        expect(refresh1.error).toContain('invalid_grant');

        // Re-authorize with fresh props + revokeExistingGrants
        propsFromAuthorize = { upstreamToken: 'token-v2-fresh', version: 2 };
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens2 = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        // FIX: Old refresh token FAILS immediately (grant was revoked)
        const refreshOld = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens1.refresh_token,
          clientId,
          clientSecret
        );
        expect(refreshOld.status).toBe(400);

        // New refresh token works correctly with fresh props
        const refreshNew = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens2.refresh_token,
          clientId,
          clientSecret
        );
        expect(refreshNew.status).toBe(200);

        // Only one grant should exist
        const grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(1);
      });

      it('should not affect grants from other clients', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });

        // Register two different clients
        const client1 = await registerClient(provider, reAuthEnv, reAuthCtx);

        const response2 = await provider.fetch(
          createMockRequest(
            'https://example.com/oauth/register',
            'POST',
            { 'Content-Type': 'application/json' },
            JSON.stringify({
              redirect_uris: ['https://other-client.example.com/callback'],
              client_name: 'Other MCP Client',
              token_endpoint_auth_method: 'client_secret_basic',
            })
          ),
          reAuthEnv,
          reAuthCtx
        );
        const c2 = await response2.json<any>();
        const client2 = { clientId: c2.client_id, clientSecret: c2.client_secret };

        // Authorize both clients
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, client1.clientId);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, client1.clientId, client1.clientSecret);

        // For client2, we need to use its redirect_uri
        const authRequest2 = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${client2.clientId}` +
            `&redirect_uri=${encodeURIComponent('https://other-client.example.com/callback')}` +
            `&scope=read%20write&state=test-state`
        );
        const authResponse2 = await provider.fetch(authRequest2, reAuthEnv, reAuthCtx);
        const code2 = new URL(authResponse2.headers.get('Location')!).searchParams.get('code')!;

        const tokenResponse2 = await provider.fetch(
          createMockRequest(
            'https://example.com/oauth/token',
            'POST',
            {
              'Content-Type': 'application/x-www-form-urlencoded',
              Authorization: `Basic ${btoa(`${client2.clientId}:${client2.clientSecret}`)}`,
            },
            `grant_type=authorization_code&code=${code2}&redirect_uri=${encodeURIComponent('https://other-client.example.com/callback')}`
          ),
          reAuthEnv,
          reAuthCtx
        );
        const tokens2 = await tokenResponse2.json<any>();

        // Should have 2 grants (one per client)
        let grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(2);

        // Re-authorize client1 with revokeExistingGrants
        propsFromAuthorize = { upstreamToken: 'token-v2', version: 2 };
        const code1b = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, client1.clientId);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1b, client1.clientId, client1.clientSecret);

        // Should still have 2 grants: new client1 grant + untouched client2 grant
        grants = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(grants.items.length).toBe(2);

        // Client2's tokens should still work
        const api2 = await callApi(provider, reAuthEnv, reAuthCtx, tokens2.access_token);
        expect(api2.status).toBe(200);
      });

      // A grant record as a version before 1.0 wrote it: no KV key metadata, so the scan
      // has to read it to learn its client.
      async function seedLegacyGrant(grantId: string, clientId: string, redirectUri?: string): Promise<void> {
        await reAuthEnv.OAUTH_KV.put(
          `grant:user-1:${grantId}`,
          JSON.stringify({
            id: grantId,
            clientId,
            userId: 'user-1',
            scope: ['read'],
            metadata: {},
            encryptedProps: 'legacy',
            createdAt: 1_700_000_000,
            refreshTokenId: `refresh-${grantId}`,
            ...(redirectUri === undefined ? {} : { redirectUri }),
          })
        );
      }

      function grantKeyOps(kv: MockKV) {
        const listSpy = vi.spyOn(kv, 'list');
        const getSpy = vi.spyOn(kv, 'get');
        // Peak number of grant reads in flight at once, which is what the batch size bounds.
        let inFlight = 0;
        let peakInFlight = 0;
        const originalGet = MockKV.prototype.get.bind(kv);
        getSpy.mockImplementation(async (key: string, options?: any) => {
          if (!key.startsWith('grant:')) return originalGet(key, options);
          inFlight++;
          peakInFlight = Math.max(peakInFlight, inFlight);
          try {
            return await originalGet(key, options);
          } finally {
            inFlight--;
          }
        });
        return {
          lists: () => listSpy.mock.calls.filter((call: any[]) => call[0]?.prefix === 'grant:user-1:').map((c) => c[0]),
          grantReads: () => getSpy.mock.calls.filter((call: any[]) => String(call[0]).startsWith('grant:')).length,
          peakInFlight: () => peakInFlight,
        };
      }

      it("finds the grant to replace from key metadata without reading any of a user's other grants", async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });
        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        // A user with more grants for another client than one KV page holds. Before key
        // metadata this cost a read per grant, which is more subrequests than a Worker has.
        const { clientId: otherClientId } = await registerClient(provider, reAuthEnv, reAuthCtx);
        const otherRequest = {
          responseType: 'code',
          clientId: otherClientId,
          redirectUri: 'https://client.example.com/callback',
          scope: ['read'],
          state: '',
        };
        for (let i = 0; i < 1200; i++) {
          await reAuthEnv.OAUTH_PROVIDER!.completeAuthorization({
            request: otherRequest as any,
            userId: 'user-1',
            metadata: {},
            scope: ['read'],
            props: {},
            revokeExistingGrants: false,
          });
        }

        const ops = grantKeyOps(reAuthEnv.OAUTH_KV);
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        // 1,201 keys is two pages of a thousand, and not one grant record was read.
        expect(ops.lists().map((args) => args.limit)).toEqual([1000, 1000]);
        expect(ops.grantReads()).toBe(0);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        // Only the same-client grant was replaced.
        const remaining: string[] = [];
        let cursor: string | undefined;
        do {
          const page = await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:', cursor });
          for (const key of page.keys) remaining.push((key.metadata as any).clientId);
          cursor = page.cursor;
        } while (cursor);
        expect(remaining.filter((id) => id === clientId)).toHaveLength(1);
        expect(remaining.filter((id) => id === otherClientId)).toHaveLength(1200);
      });

      it('reads only grants written without key metadata, revoking the matching ones and sparing the rest', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });
        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);
        const code1 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code1, clientId, clientSecret);

        for (let i = 0; i < 5; i++) await seedLegacyGrant(`mine-${i}`, clientId);
        for (let i = 0; i < 3; i++) await seedLegacyGrant(`theirs-${i}`, 'some-other-client');

        const ops = grantKeyOps(reAuthEnv.OAUTH_KV);
        const code2 = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        // The eight legacy records were read, all in one batch; the grant with metadata was not.
        expect(ops.grantReads()).toBe(8);
        expect(ops.peakInFlight()).toBe(8);
        await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code2, clientId, clientSecret);

        const after = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        const ids = after.items.map((grant) => grant.id).sort();
        expect(ids.filter((id) => id.startsWith('mine-'))).toEqual([]);
        expect(ids.filter((id) => id.startsWith('theirs-'))).toEqual(['theirs-0', 'theirs-1', 'theirs-2']);
        expect(after.items.filter((grant) => grant.clientId === clientId)).toHaveLength(1);
      });

      it('reads legacy grants 50 at a time by default', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });
        const { clientId } = await registerClient(provider, reAuthEnv, reAuthCtx);
        for (let i = 0; i < 60; i++) await seedLegacyGrant(`legacy-${i}`, 'some-other-client');

        const ops = grantKeyOps(reAuthEnv.OAUTH_KV);
        await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);

        expect(ops.grantReads()).toBe(60);
        expect(ops.peakInFlight()).toBe(50);
      });

      it('writes a grant without key metadata when it would exceed the KV limit, and still replaces it later', async () => {
        // A resource long enough that clientId + resource cannot fit in a kilobyte of
        // metadata. The mock rejects oversize metadata exactly as KV does.
        const longPath = `/${'x'.repeat(1100)}`;
        const longResource = `https://example.com${longPath}`;
        const redirectUri = 'https://client.example.com/callback';
        const provider = new OAuthProvider({
          apiRoute: [`${longPath}/`],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
          resourceMetadata: { resource: longResource },
        });
        const registration = await provider.fetch(
          createMockRequest(
            'https://example.com/oauth/register',
            'POST',
            { 'Content-Type': 'application/json' },
            JSON.stringify({ redirect_uris: [redirectUri], token_endpoint_auth_method: 'none' })
          ),
          reAuthEnv,
          reAuthCtx
        );
        const { client_id: clientId } = await registration.json<any>();
        const authorize = () =>
          provider.fetch(
            createMockRequest(
              `https://example.com/authorize?response_type=code&client_id=${clientId}` +
                `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read` +
                `&code_challenge=${'a'.repeat(43)}&code_challenge_method=S256`
            ),
            reAuthEnv,
            reAuthCtx
          );

        expect((await authorize()).status).toBe(302);
        const first = await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' });
        expect(first.keys).toHaveLength(1);
        expect(first.keys[0].metadata).toBeUndefined();

        const ops = grantKeyOps(reAuthEnv.OAUTH_KV);
        expect((await authorize()).status).toBe(302);
        expect(ops.grantReads()).toBe(1);
        const second = await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' });
        expect(second.keys).toHaveLength(1);
        expect(second.keys[0].name).not.toBe(first.keys[0].name);
      });

      it('rewrites a legacy grant with key metadata when it is refreshed', async () => {
        const provider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerWithRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });
        const { clientId, clientSecret } = await registerClient(provider, reAuthEnv, reAuthCtx);
        const code = await authorizeAndGetCode(provider, reAuthEnv, reAuthCtx, clientId);
        const tokens = await exchangeCodeForTokens(provider, reAuthEnv, reAuthCtx, code, clientId, clientSecret);

        // Strip the metadata, as if a version before 1.0 had written the record.
        const [{ name: grantKey, metadata }] = (await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' })).keys;
        expect(metadata).toMatchObject({ clientId });
        await reAuthEnv.OAUTH_KV.put(grantKey, (await reAuthEnv.OAUTH_KV.get(grantKey)) as string);
        expect((await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' })).keys[0].metadata).toBeUndefined();

        const refreshed = await refreshTokens(
          provider,
          reAuthEnv,
          reAuthCtx,
          tokens.refresh_token,
          clientId,
          clientSecret
        );
        expect(refreshed.status).toBe(200);
        expect((await reAuthEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' })).keys[0].metadata).toMatchObject({
          clientId,
        });
      });

      it('revokes every old grant across multiple pages when batch size is smaller than total', async () => {
        // Phase 1: create 5 grants for the same user+client without revoking.
        const noRevokeProvider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: createDefaultHandlerNoRevoke(() => propsFromAuthorize),
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });

        const { clientId, clientSecret } = await registerClient(noRevokeProvider, reAuthEnv, reAuthCtx);

        for (let i = 0; i < 5; i++) {
          const code = await authorizeAndGetCode(noRevokeProvider, reAuthEnv, reAuthCtx, clientId);
          await exchangeCodeForTokens(noRevokeProvider, reAuthEnv, reAuthCtx, code, clientId, clientSecret);
        }

        const before = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(before.items.length).toBe(5);

        // Phase 2: re-authorize; every earlier grant for this client is revoked. (Paging across KV list
        // pages is covered by the 1,201-grant test above.)
        const smallBatchHandler = {
          async fetch(request: Request, env: any, _ctx: ExecutionContext) {
            const url = new URL(request.url);
            if (url.pathname === '/authorize') {
              const oauthReqInfo = await env.OAUTH_PROVIDER.parseAuthRequest(request);
              const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
                request: oauthReqInfo,
                userId: 'user-1',
                metadata: {},
                scope: oauthReqInfo.scope,
                props: propsFromAuthorize,
              });
              return Response.redirect(redirectTo, 302);
            }
            return new Response('OK', { status: 200 });
          },
        };
        const revokeProvider = new OAuthProvider({
          apiRoute: ['/api/'],
          apiHandler: TestApiHandler,
          defaultHandler: smallBatchHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          clientRegistrationEndpoint: '/oauth/register',
          scopesSupported: ['read', 'write'],
        });

        const code = await authorizeAndGetCode(revokeProvider, reAuthEnv, reAuthCtx, clientId);
        await exchangeCodeForTokens(revokeProvider, reAuthEnv, reAuthCtx, code, clientId, clientSecret);

        // Only the new grant remains.
        const after = await reAuthEnv.OAUTH_PROVIDER!.listUserGrants('user-1');
        expect(after.items.length).toBe(1);
        expect(after.items[0].clientId).toBe(clientId);
      });
    });
  });

  describe('RFC 8252 Loopback Redirect URI Port Flexibility', () => {
    let clientId: string;
    let clientSecret: string;

    // Helper to register a client with given redirect URIs
    async function registerClient(redirectUris: string[], authMethod = 'client_secret_post') {
      const clientData = {
        redirect_uris: redirectUris,
        client_name: 'Loopback Test Client',
        token_endpoint_auth_method: authMethod,
      };

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify(clientData)
      );

      const response = await oauthProvider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    }

    // Helper to make an authorization request
    async function makeAuthRequest(redirectUri: string) {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          `&scope=read&state=xyz123`
      );
      return oauthProvider.fetch(authRequest, mockEnv, mockCtx);
    }

    // Helper to extract auth code from redirect response
    function extractCode(response: Response): string {
      const location = response.headers.get('Location')!;
      const url = new URL(location);
      return url.searchParams.get('code')!;
    }

    // Helper to exchange auth code for tokens
    async function exchangeCode(code: string, redirectUri: string) {
      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );

      return oauthProvider.fetch(tokenRequest, mockEnv, mockCtx);
    }

    describe('should allow different ports for loopback redirect URIs', () => {
      it('should accept 127.0.0.1 with different port than registered', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with no port when registered has port', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with port when registered has no port', async () => {
        await registerClient(['http://127.0.0.1/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept IPv6 loopback [::1] with different port', async () => {
        await registerClient(['http://[::1]:8080/callback']);
        const response = await makeAuthRequest('http://[::1]:43210/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept 127.0.0.1 with same port (exact match still works)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        const response = await makeAuthRequest('http://127.0.0.1:8080/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept loopback in the full 127.x.x.x range', async () => {
        await registerClient(['http://127.255.255.255:8080/callback']);
        const response = await makeAuthRequest('http://127.255.255.255:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with different port than registered', async () => {
        await registerClient(['http://localhost:8080/callback']);
        const response = await makeAuthRequest('http://localhost:52431/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with no port when registered has port', async () => {
        await registerClient(['http://localhost:8080/callback']);
        const response = await makeAuthRequest('http://localhost/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should accept localhost with port when registered has no port', async () => {
        await registerClient(['http://localhost/callback']);
        const response = await makeAuthRequest('http://localhost:9999/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });
    });

    describe('should reject loopback URIs when non-port components differ', () => {
      it('should reject loopback with different path', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.1:8080/evil')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback with different scheme (http vs https)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('https://127.0.0.1:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback with different hostname (127.0.0.1 vs 127.0.0.2)', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.2:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject loopback IPv4 vs IPv6 mismatch', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://[::1]:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject localhost vs IPv4 loopback hostname mismatch', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);
        await expect(makeAuthRequest('http://localhost:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject IPv4 loopback when only localhost is registered', async () => {
        await registerClient(['http://localhost:8080/callback']);
        await expect(makeAuthRequest('http://127.0.0.1:8080/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should reject localhost with different path', async () => {
        await registerClient(['http://localhost:8080/callback']);
        await expect(makeAuthRequest('http://localhost:9999/evil')).rejects.toThrow('Invalid redirect URI');
      });
    });

    describe('should preserve exact match for non-loopback URIs', () => {
      it('should reject non-loopback with different port', async () => {
        await registerClient(['https://example.com:8080/callback']);
        await expect(makeAuthRequest('https://example.com:9090/callback')).rejects.toThrow('Invalid redirect URI');
      });

      it('should accept non-loopback with exact match', async () => {
        await registerClient(['https://example.com/callback']);
        const response = await makeAuthRequest('https://example.com/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });
    });

    describe('should validate loopback redirect URI in token exchange', () => {
      it('should accept token exchange with the ephemeral loopback port the authorization request used', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // RFC 8252 §7.3: any port matches the registered loopback URI.
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // OAuth 2.1 §4.1.3: the token request repeats the same redirect_uri.
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
      });

      it('should accept token exchange with the ephemeral localhost port the authorization request used', async () => {
        await registerClient(['http://localhost:8080/callback']);

        const authResponse = await makeAuthRequest('http://localhost:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        const tokenResponse = await exchangeCode(code, 'http://localhost:52431/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
      });

      it('should reject token exchange with a loopback port other than the authorization request used', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // The port is registered-compatible but not the one the code was delivered to.
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:33333/callback');
        expect(tokenResponse.status).toBe(400);
        await expect(tokenResponse.json()).resolves.toMatchObject({
          error: 'invalid_grant',
          error_description: 'redirect_uri does not match the authorization request',
        });
      });

      it('should reject token exchange with non-matching loopback path', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Authorize with valid loopback
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // Exchange with different path
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/evil');
        expect(tokenResponse.status).toBe(400);
        const error = await tokenResponse.json<any>();
        expect(error.error).toBe('invalid_grant');
      });
    });

    describe('should validate loopback redirect URI in completeAuthorization', () => {
      it('should reject completeAuthorization with tampered non-loopback redirect URI', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Get helpers
        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        // Parse a valid auth request
        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://127.0.0.1:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        // Tamper with redirect URI to a non-loopback address
        const tamperedRequest = { ...oauthReqInfo, redirectUri: 'https://attacker.com/callback' };

        await expect(
          helpers.completeAuthorization({
            request: tamperedRequest,
            userId: 'test-user-123',
            metadata: {},
            scope: tamperedRequest.scope,
            props: {},
          })
        ).rejects.toThrow('Invalid redirect URI');
      });

      it('should accept completeAuthorization with valid loopback different port', async () => {
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Get helpers
        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        // Parse auth request with different port
        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://127.0.0.1:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        // Should succeed - loopback with different port
        const result = await helpers.completeAuthorization({
          request: oauthReqInfo,
          userId: 'test-user-123',
          metadata: {},
          scope: oauthReqInfo.scope,
          props: {},
        });

        expect(result.redirectTo).toContain('http://127.0.0.1:52431/callback');
        expect(result.redirectTo).toContain('code=');
      });

      it('should accept completeAuthorization with valid localhost different port', async () => {
        await registerClient(['http://localhost:8080/callback']);

        await oauthProvider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
        const helpers = mockEnv.OAUTH_PROVIDER!;

        const authRequest = createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${clientId}` +
            `&redirect_uri=${encodeURIComponent('http://localhost:52431/callback')}` +
            `&scope=read&state=xyz123`
        );
        const oauthReqInfo = await helpers.parseAuthRequest(authRequest);

        const result = await helpers.completeAuthorization({
          request: oauthReqInfo,
          userId: 'test-user-123',
          metadata: {},
          scope: oauthReqInfo.scope,
          props: {},
        });

        expect(result.redirectTo).toContain('http://localhost:52431/callback');
        expect(result.redirectTo).toContain('code=');
      });
    });

    describe('full end-to-end flow with loopback ephemeral ports', () => {
      it('should complete full auth code flow with different loopback ports at each stage', async () => {
        // Register with one port
        await registerClient(['http://127.0.0.1:8080/callback']);

        // Authorize with an ephemeral port (simulating native app)
        const authResponse = await makeAuthRequest('http://127.0.0.1:52431/callback');
        expect(authResponse.status).toBe(302);

        const location = authResponse.headers.get('Location')!;
        // Verify the redirect goes to the ephemeral port, not the registered one
        expect(location).toContain('http://127.0.0.1:52431/callback');
        const code = extractCode(authResponse);

        // Exchange code with the same ephemeral port used during authorization
        const tokenResponse = await exchangeCode(code, 'http://127.0.0.1:52431/callback');
        expect(tokenResponse.status).toBe(200);

        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
        expect(tokens.refresh_token).toBeDefined();
        expect(tokens.token_type).toBe('bearer');

        // Use the access token to access a protected API
        const apiRequest = createMockRequest('https://example.com/api/test', 'GET', {
          Authorization: `Bearer ${tokens.access_token}`,
        });
        const apiResponse = await oauthProvider.fetch(apiRequest, mockEnv, mockCtx);
        expect(apiResponse.status).toBe(200);
      });

      it('should complete full flow with IPv6 loopback', async () => {
        await registerClient(['http://[::1]:3000/callback']);

        // Authorize with different port
        const authResponse = await makeAuthRequest('http://[::1]:48721/callback');
        expect(authResponse.status).toBe(302);
        const code = extractCode(authResponse);

        // Exchange with the port used during auth
        const tokenResponse = await exchangeCode(code, 'http://[::1]:48721/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
      });

      it('should complete full flow with localhost', async () => {
        await registerClient(['http://localhost:3000/callback']);

        const authResponse = await makeAuthRequest('http://localhost:48721/callback');
        expect(authResponse.status).toBe(302);
        const location = authResponse.headers.get('Location')!;
        expect(location).toContain('http://localhost:48721/callback');
        const code = extractCode(authResponse);

        const tokenResponse = await exchangeCode(code, 'http://localhost:48721/callback');
        expect(tokenResponse.status).toBe(200);
        const tokens = await tokenResponse.json<any>();
        expect(tokens.access_token).toBeDefined();
      });
    });

    describe('multiple registered redirect URIs with loopback', () => {
      it('should match correct loopback URI from multiple registered URIs', async () => {
        await registerClient([
          'https://example.com/callback',
          'http://127.0.0.1:8080/callback',
          'http://127.0.0.1:8080/other-callback',
        ]);

        // Should match the second registered URI (loopback with port flexibility)
        const response = await makeAuthRequest('http://127.0.0.1:55555/callback');
        expect(response.status).toBe(302);
        expect(response.headers.get('Location')).toContain('code=');
      });

      it('should still reject when no registered URI matches loopback criteria', async () => {
        await registerClient(['https://example.com/callback', 'http://127.0.0.1:8080/other-path']);

        // Different path, should not match any registered URI
        await expect(makeAuthRequest('http://127.0.0.1:55555/callback')).rejects.toThrow('Invalid redirect URI');
      });
    });
  });

  describe('Default Refresh Token TTL', () => {
    let clientId: string;
    let clientSecret: string;
    const redirectUri = 'https://client.example.com/callback';

    async function registerTestClient(provider: OAuthProvider<TestEnv>) {
      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [redirectUri],
          client_name: 'TTL Test Client',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    }

    async function getAuthCodeAndExchange(provider: OAuthProvider<TestEnv>) {
      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read%20write&state=xyz123`
      );
      const authResponse = await provider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokenResponse = await provider.fetch(tokenRequest, mockEnv, mockCtx);
      return tokenResponse.json<any>();
    }

    it('should apply 30-day default refresh token TTL when not specified', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
      });
      await registerTestClient(provider);
      const tokens = await getAuthCodeAndExchange(provider);

      expect(tokens.refresh_token).toBeDefined();

      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grant = await mockEnv.OAUTH_KV.get(grantEntries.keys[0].name, { type: 'json' });
      const now = Math.floor(Date.now() / 1000);
      const thirtyDays = 30 * 24 * 60 * 60;

      expect(grant.expiresAt).toBeDefined();
      expect(grant.expiresAt).toBeGreaterThan(now);
      expect(grant.expiresAt).toBeLessThanOrEqual(now + thirtyDays);
    });

    it('should allow opting into infinite TTL by explicitly passing undefined', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: undefined,
      });
      await registerTestClient(provider);
      const tokens = await getAuthCodeAndExchange(provider);

      expect(tokens.refresh_token).toBeDefined();

      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grant = await mockEnv.OAUTH_KV.get(grantEntries.keys[0].name, { type: 'json' });

      expect(grant.expiresAt).toBeUndefined();
    });

    it('should allow overriding the default TTL with a custom value', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: 86400,
      });
      await registerTestClient(provider);
      const tokens = await getAuthCodeAndExchange(provider);

      expect(tokens.refresh_token).toBeDefined();

      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grant = await mockEnv.OAUTH_KV.get(grantEntries.keys[0].name, { type: 'json' });
      const now = Math.floor(Date.now() / 1000);

      expect(grant.expiresAt).toBeDefined();
      expect(grant.expiresAt).toBeLessThanOrEqual(now + 86400);
      expect(grant.expiresAt).toBeGreaterThan(now + 86300);
    });

    it('should clamp access token TTL during refresh when remaining lifetime is shorter', async () => {
      const shortRefreshTTL = 1800;
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        accessTokenTTL: 3600,
        refreshTokenTTL: shortRefreshTTL,
      });
      await registerTestClient(provider);
      const tokens = await getAuthCodeAndExchange(provider);

      // Initial access token is not clamped (full refresh TTL remaining)
      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();

      // Use the refresh token to get a new access token
      const refreshParams = new URLSearchParams();
      refreshParams.append('grant_type', 'refresh_token');
      refreshParams.append('refresh_token', tokens.refresh_token);
      refreshParams.append('client_id', clientId);
      refreshParams.append('client_secret', clientSecret);

      const refreshRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        refreshParams.toString()
      );
      const refreshResponse = await provider.fetch(refreshRequest, mockEnv, mockCtx);
      const refreshedTokens = await refreshResponse.json<any>();

      // Refreshed access token TTL should be clamped to remaining refresh token lifetime
      expect(refreshedTokens.expires_in).toBeLessThanOrEqual(shortRefreshTTL);
    });
  });

  describe('Client Registration TTL', () => {
    it('should store DCR clients with TTL when clientRegistrationTTL is set', async () => {
      const ttl = 7776000; // 90 days
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationTTL: ttl,
      });

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://app.example.com/callback'],
          client_name: 'TTL Client',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      expect(response.status).toBe(201);

      const client = await response.json<any>();
      const now = Math.floor(Date.now() / 1000);

      // client_secret_expires_at should reflect the TTL
      expect(client.client_secret_expires_at).toBeGreaterThan(now);
      expect(client.client_secret_expires_at).toBeLessThanOrEqual(now + ttl);

      // Verify the client exists in KV
      const stored = await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' });
      expect(stored).not.toBeNull();
    });

    it('should auto-expire DCR clients after TTL elapses', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        // Cloudflare KV (and MockKV) reject TTLs under 60s, so use the minimum and advance
        // the mock clock past it to deterministically exercise auto-expiry without sleeping.
        clientRegistrationTTL: 60,
      });

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://app.example.com/callback'],
          client_name: 'Short-lived Client',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      // Client should exist immediately
      expect(await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' })).not.toBeNull();

      // Advance past the TTL
      mockEnv.OAUTH_KV.advanceTime(61_000);

      // Client should be auto-deleted by KV TTL
      expect(await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' })).toBeNull();
    });

    it('should return client_secret_expires_at = 0 when clientRegistrationTTL is explicitly undefined', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationTTL: undefined,
      });

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://app.example.com/callback'],
          client_name: 'Permanent Client',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      expect(client.client_secret_expires_at).toBe(0);
    });

    it('should not include client_secret_expires_at for public clients', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationTTL: 7776000,
      });

      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://spa.example.com/callback'],
          client_name: 'SPA',
          token_endpoint_auth_method: 'none',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      expect(client.client_secret).toBeUndefined();
      expect(client.client_secret_expires_at).toBeUndefined();
    });

    it('should not apply clientRegistrationTTL to clients created via OAuthHelpers.createClient', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationTTL: 60, // KV's minimum storable lifetime
      });

      // Use the default handler to trigger a request that populates OAUTH_PROVIDER
      const initRequest = createMockRequest('https://example.com/');
      await provider.fetch(initRequest, mockEnv, mockCtx);

      // Create a client via OAuthHelpers (programmatic, not DCR)
      const client = await mockEnv.OAUTH_PROVIDER!.createClient({
        redirectUris: ['https://app.example.com/callback'],
        clientName: 'Manual Client',
      });

      // Let the DCR TTL elapse
      mockEnv.OAUTH_KV.advanceTime(61_000);

      // Client created via createClient should still exist (not affected by clientRegistrationTTL)
      const stored = await mockEnv.OAUTH_KV.get(`client:${client.clientId}`, { type: 'json' });
      expect(stored).not.toBeNull();
    });

    it('should preserve TTL when updating a DCR client via updateClient', async () => {
      const provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        // KV's minimum storable TTL; advance the mock clock past it below.
        clientRegistrationTTL: 60,
      });

      // Register a DCR client
      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://app.example.com/callback'],
          client_name: 'Update TTL Client',
          token_endpoint_auth_method: 'client_secret_basic',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();

      // Initialize OAUTH_PROVIDER
      const initRequest = createMockRequest('https://example.com/');
      await provider.fetch(initRequest, mockEnv, mockCtx);

      // Update the client (should re-apply TTL, not strip it)
      await mockEnv.OAUTH_PROVIDER!.updateClient(client.client_id, {
        clientName: 'Updated Name',
      });

      // Client should still exist immediately after update
      const stored = await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' });
      expect(stored).not.toBeNull();
      expect(stored.clientName).toBe('Updated Name');

      // Advance past the TTL
      mockEnv.OAUTH_KV.advanceTime(61_000);

      // Client should have expired (TTL was preserved on update)
      const expired = await mockEnv.OAUTH_KV.get(`client:${client.client_id}`, { type: 'json' });
      expect(expired).toBeNull();
    });
  });

  describe('Active client registrations are renewed', () => {
    const NINETY_DAYS = 90 * 24 * 60 * 60;
    const REDIRECT_URI = 'https://app.example.com/callback';
    type Credentials = { client_id: string; client_secret: string };

    // Explicit `clientRegistrationTTL: undefined` disables the TTL, so overrides are spread
    // rather than passed positionally, where `undefined` would select a default.
    function makeProvider(overrides: Partial<OAuthProviderOptions<TestEnv>> = {}) {
      return new OAuthProvider<TestEnv>({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        clientRegistrationTTL: NINETY_DAYS,
        ...overrides,
      });
    }

    async function registerDcr(provider: OAuthProvider<TestEnv>): Promise<Credentials> {
      const response = await provider.fetch(
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'client_secret_post' })
        ),
        mockEnv,
        mockCtx
      );
      expect(response.status).toBe(201);
      return response.json<any>();
    }

    async function tokenRequest(provider: OAuthProvider<TestEnv>, client: Credentials, params: Record<string, string>) {
      return provider.fetch(
        createMockRequest(
          'https://example.com/oauth/token',
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            client_id: client.client_id,
            client_secret: client.client_secret,
            ...params,
          }).toString()
        ),
        mockEnv,
        mockCtx
      );
    }

    async function issueTokens(provider: OAuthProvider<TestEnv>, client: Credentials) {
      const authResponse = await provider.fetch(
        createMockRequest(
          `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
            `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=read%20write&state=s`
        ),
        mockEnv,
        mockCtx
      );
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;
      const response = await tokenRequest(provider, client, {
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
      });
      expect(response.status).toBe(200);
      return response.json<any>();
    }

    const refresh = (provider: OAuthProvider<TestEnv>, client: Credentials, refreshToken: string) =>
      tokenRequest(provider, client, { grant_type: 'refresh_token', refresh_token: refreshToken });

    const readClient = (clientId: string) => mockEnv.OAUTH_KV.get(`client:${clientId}`, { type: 'json' });

    /** Rewrite a stored registration so that it expires `inSeconds` from now, as an old registration would. */
    async function ageRegistration(clientId: string, inSeconds: number) {
      const record = await readClient(clientId);
      const registrationExpiresAt = Math.floor(Date.now() / 1000) + inSeconds;
      await mockEnv.OAUTH_KV.put(`client:${clientId}`, JSON.stringify({ ...record, registrationExpiresAt }), {
        expirationTtl: inSeconds,
      });
    }

    function clientWrites() {
      const put = vi.spyOn(mockEnv.OAUTH_KV, 'put');
      return () => put.mock.calls.filter(([key]) => String(key).startsWith('client:'));
    }

    const nowSeconds = () => Math.floor(Date.now() / 1000);

    it('stamps a dynamically registered client with the expiry it was written under, and keeps the stamp internal', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      const stored = await readClient(client.client_id);
      expect(stored.registrationExpiresAt).toBe(stored.registrationDate + NINETY_DAYS);

      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const seen = await mockEnv.OAUTH_PROVIDER!.lookupClient(client.client_id);
      expect(seen).not.toBeNull();
      expect(seen).not.toHaveProperty('registrationExpiresAt');
    });

    it('does not touch a registration with more than half its lifetime left', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      const tokens = await issueTokens(provider, client);
      const writes = clientWrites();

      expect((await refresh(provider, client, tokens.refresh_token)).status).toBe(200);
      expect(writes()).toEqual([]);
    });

    it('renews a registration past half its lifetime on the next successful token request, once', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      const tokens = await issueTokens(provider, client);
      await ageRegistration(client.client_id, 100);
      const writes = clientWrites();

      const first = await refresh(provider, client, tokens.refresh_token);
      expect(first.status).toBe(200);
      expect(writes()).toHaveLength(1);
      expect(writes()[0][2]).toEqual({ expirationTtl: NINETY_DAYS });
      const renewed = await readClient(client.client_id);
      expect(renewed.registrationExpiresAt).toBeGreaterThanOrEqual(nowSeconds() + NINETY_DAYS - 5);
      expect(renewed.clientSecret).toBeDefined();

      // The record outlives the expiry it had, and the next request does not write again.
      mockEnv.OAUTH_KV.advanceTime(101_000);
      expect(await readClient(client.client_id)).not.toBeNull();
      const second = await refresh(provider, client, (await first.json<any>()).refresh_token);
      expect(second.status).toBe(200);
      expect(writes()).toHaveLength(1);
    });

    it('renews on a successful revocation request as well', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      const tokens = await issueTokens(provider, client);
      await ageRegistration(client.client_id, 100);
      const writes = clientWrites();

      const response = await tokenRequest(provider, client, { token: tokens.access_token });
      expect(response.status).toBe(200);
      expect(writes()).toHaveLength(1);
    });

    it('does not renew when the token request fails', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      await issueTokens(provider, client);
      await ageRegistration(client.client_id, 100);
      const writes = clientWrites();

      const response = await refresh(provider, client, 'not-a-refresh-token');
      expect(response.status).toBe(400);
      expect(writes()).toEqual([]);
    });

    it('does not renew when onError restyles a failure as a 2xx response', async () => {
      const provider = makeProvider({
        onError: ({ code, description }) => Response.json({ ok: false, code, description }, { status: 200 }),
      });
      const client = await registerDcr(provider);
      await issueTokens(provider, client);
      await ageRegistration(client.client_id, 100);
      const writes = clientWrites();

      const response = await refresh(provider, client, 'not-a-refresh-token');
      expect(response.status).toBe(200);
      expect(await response.json<any>()).toMatchObject({ ok: false, code: 'invalid_grant' });
      expect(writes()).toEqual([]);
    });

    it('never touches a client created through createClient()', async () => {
      const provider = makeProvider({ clientRegistrationTTL: 60 });
      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const created = await mockEnv.OAUTH_PROVIDER!.createClient({
        redirectUris: [REDIRECT_URI],
        tokenEndpointAuthMethod: 'client_secret_post',
      });
      const client = { client_id: created.clientId, client_secret: created.clientSecret! };
      expect(await readClient(client.client_id)).not.toHaveProperty('registrationExpiresAt');

      const tokens = await issueTokens(provider, client);
      const writes = clientWrites();
      expect((await refresh(provider, client, tokens.refresh_token)).status).toBe(200);
      expect(writes()).toEqual([]);

      // Still there long after a dynamically registered client would have expired.
      mockEnv.OAUTH_KV.advanceTime(61_000);
      expect(await readClient(client.client_id)).not.toBeNull();
    });

    it('leaves a registration from before the stamp existed on its original schedule', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      // A record written by a version that did not stamp `registrationExpiresAt`, with 100s left.
      const { registrationExpiresAt: _stamp, ...legacy } = await readClient(client.client_id);
      await mockEnv.OAUTH_KV.put(`client:${client.client_id}`, JSON.stringify(legacy), { expirationTtl: 100 });
      const tokens = await issueTokens(provider, client);
      const writes = clientWrites();

      expect((await refresh(provider, client, tokens.refresh_token)).status).toBe(200);
      expect(writes()).toEqual([]);
      mockEnv.OAUTH_KV.advanceTime(101_000);
      expect(await readClient(client.client_id)).toBeNull();
    });

    it('stamps and renews nothing when clientRegistrationTTL is unset', async () => {
      const provider = makeProvider({ clientRegistrationTTL: undefined });
      const client = await registerDcr(provider);
      expect(await readClient(client.client_id)).not.toHaveProperty('registrationExpiresAt');
      const tokens = await issueTokens(provider, client);
      const writes = clientWrites();

      expect((await refresh(provider, client, tokens.refresh_token)).status).toBe(200);
      expect(writes()).toEqual([]);
    });

    it('re-stamps the expiry when updateClient() re-applies the TTL', async () => {
      const provider = makeProvider();
      const client = await registerDcr(provider);
      await ageRegistration(client.client_id, 100);
      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);

      await mockEnv.OAUTH_PROVIDER!.updateClient(client.client_id, { clientName: 'Renamed' });
      const updated = await readClient(client.client_id);
      expect(updated.clientName).toBe('Renamed');
      expect(updated.registrationExpiresAt).toBeGreaterThanOrEqual(nowSeconds() + NINETY_DAYS - 5);
    });

    it('keeps a createClient() client permanent when updateClient() rewrites it', async () => {
      const provider = makeProvider();
      await provider.fetch(createMockRequest('https://example.com/'), mockEnv, mockCtx);
      const client = await mockEnv.OAUTH_PROVIDER!.createClient({ redirectUris: [REDIRECT_URI] });

      await mockEnv.OAUTH_PROVIDER!.updateClient(client.clientId, { clientName: 'Renamed' });
      const updated = await readClient(client.clientId);
      expect(updated.clientName).toBe('Renamed');
      expect(updated).not.toHaveProperty('registrationExpiresAt');

      mockEnv.OAUTH_KV.advanceTime((NINETY_DAYS + 1) * 1000);
      expect(await readClient(client.clientId)).not.toBeNull();
    });
  });

  describe('deleteClient cascading to grants', () => {
    let provider: OAuthProvider<TestEnv>;
    let clientId: string;
    let clientSecret: string;
    const redirectUri = 'https://client.example.com/callback';

    beforeEach(async () => {
      provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: undefined, // infinite, to avoid expiry during test
      });

      // Initialize OAUTH_PROVIDER
      const initRequest = createMockRequest('https://example.com/');
      await provider.fetch(initRequest, mockEnv, mockCtx);

      // Register a client via DCR
      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [redirectUri],
          client_name: 'Cascade Test Client',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();
      clientId = client.client_id;
      clientSecret = client.client_secret;
    });

    async function authorizeAndGetTokens(userId: string) {
      // Create a custom default handler for this specific userId
      const customDefaultHandler = {
        async fetch(request: Request, env: TestEnv, ctx: ExecutionContext) {
          const url = new URL(request.url);
          if (url.pathname === '/authorize') {
            const oauthReqInfo = await env.OAUTH_PROVIDER!.parseAuthRequest(request);
            const { redirectTo } = await env.OAUTH_PROVIDER!.completeAuthorization({
              request: oauthReqInfo,
              userId,
              metadata: { test: true },
              scope: oauthReqInfo.scope,
              props: { userId },
              revokeExistingGrants: false,
            });
            return Response.redirect(redirectTo, 302);
          }
          return new Response('Default handler', { status: 200 });
        },
      };

      const customProvider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: customDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: undefined,
      });

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read%20write&state=abc`
      );
      const authResponse = await customProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokenResponse = await customProvider.fetch(tokenRequest, mockEnv, mockCtx);
      return tokenResponse.json<any>();
    }

    it('deletes the client before its grants, and reads no grant it can match from metadata', async () => {
      await authorizeAndGetTokens('user-1');
      // Plenty of other clients' grants, as a real namespace has: matched from key metadata, never read.
      for (let i = 0; i < 20; i++) {
        await mockEnv.OAUTH_KV.put(`grant:other-${i}:othergrant${String(i).padStart(6, '0')}`, '{}', {
          metadata: { clientId: 'other-client' },
        });
      }
      const reads: string[] = [];
      const get = mockEnv.OAUTH_KV.get.bind(mockEnv.OAUTH_KV);
      mockEnv.OAUTH_KV.get = ((key: string, options?: any) => {
        reads.push(key);
        return get(key, options);
      }) as typeof mockEnv.OAUTH_KV.get;

      // Revocation fails partway (a subrequest limit, say): the client must already be gone.
      const del = mockEnv.OAUTH_KV.delete.bind(mockEnv.OAUTH_KV);
      mockEnv.OAUTH_KV.delete = (async (key: string) => {
        if (key.startsWith('token:')) throw new Error('Too many subrequests');
        return del(key);
      }) as typeof mockEnv.OAUTH_KV.delete;
      await expect(mockEnv.OAUTH_PROVIDER!.deleteClient(clientId)).rejects.toThrow('Too many subrequests');
      expect(await get(`client:${clientId}`)).toBeNull();
      expect(reads.filter((key) => key.startsWith('grant:other-'))).toEqual([]);

      // Calling it again finishes the job.
      mockEnv.OAUTH_KV.delete = del as typeof mockEnv.OAUTH_KV.delete;
      await mockEnv.OAUTH_PROVIDER!.deleteClient(clientId);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:user-1:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'token:user-1:' })).keys).toHaveLength(0);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:other-' })).keys).toHaveLength(20);
    });

    it('revokes grants as the scan finds them, so a scan cut short still makes progress', async () => {
      const tokens = await authorizeAndGetTokens('aaa-user');
      // Make the target's grant a legacy one (no key metadata) that sorts first, followed by more
      // legacy grants than one read batch: the scan dies reading the second batch.
      const [grantKey] = (await mockEnv.OAUTH_KV.list({ prefix: 'grant:aaa-user:' })).keys.map((key) => key.name);
      await mockEnv.OAUTH_KV.put(grantKey, (await mockEnv.OAUTH_KV.get(grantKey))!);
      for (let i = 0; i < 60; i++) {
        await mockEnv.OAUTH_KV.put(
          `grant:zzz-${String(i).padStart(2, '0')}:legacygrant${String(i).padStart(5, '0')}`,
          JSON.stringify({ id: `legacygrant${String(i).padStart(5, '0')}`, clientId: 'other-client' })
        );
      }
      const get = mockEnv.OAUTH_KV.get.bind(mockEnv.OAUTH_KV);
      mockEnv.OAUTH_KV.get = ((key: string, options?: any) => {
        if (key.startsWith('grant:zzz-55:')) throw new Error('Too many subrequests');
        return get(key, options);
      }) as typeof mockEnv.OAUTH_KV.get;

      await expect(mockEnv.OAUTH_PROVIDER!.deleteClient(clientId)).rejects.toThrow('Too many subrequests');
      // The first batch's match was revoked before the scan reached the failing read.
      expect(await get(grantKey)).toBeNull();
      const api = await provider.fetch(
        createMockRequest('https://example.com/api/test', 'GET', { Authorization: `Bearer ${tokens.access_token}` }),
        mockEnv,
        mockCtx
      );
      expect(api.status).toBe(401);
    });

    it('revokes a client with more grants than one KV page', async () => {
      // Revoking a page's grants must not make the next page skip any: KV cursors continue after a key.
      for (let i = 0; i < 1005; i++) {
        await mockEnv.OAUTH_KV.put(
          `grant:user-${String(i).padStart(4, '0')}:grant${String(i).padStart(11, '0')}`,
          '{}',
          {
            metadata: { clientId },
          }
        );
      }
      await mockEnv.OAUTH_PROVIDER!.deleteClient(clientId);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('should delete all grants and tokens when a client is deleted', async () => {
      // Create grants for two different users
      const tokens1 = await authorizeAndGetTokens('user-1');
      const tokens2 = await authorizeAndGetTokens('user-2');

      // Verify grants and tokens exist
      const grantsBefore = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const tokensBefore = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(grantsBefore.keys.length).toBe(2);
      expect(tokensBefore.keys.length).toBe(2);

      // Verify access tokens work
      const apiRequest1 = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens1.access_token}`,
      });
      const apiResponse1 = await provider.fetch(apiRequest1, mockEnv, mockCtx);
      expect(apiResponse1.status).toBe(200);

      // Delete the client
      await mockEnv.OAUTH_PROVIDER!.deleteClient(clientId);

      // Verify all grants are gone
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(0);

      // Verify all tokens are gone
      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(0);

      // Verify the client itself is gone
      const clientData = await mockEnv.OAUTH_KV.get(`client:${clientId}`, { type: 'json' });
      expect(clientData).toBeNull();

      // Verify access tokens no longer work
      const apiRequest2 = createMockRequest('https://example.com/api/test', 'GET', {
        Authorization: `Bearer ${tokens1.access_token}`,
      });
      const apiResponse2 = await provider.fetch(apiRequest2, mockEnv, mockCtx);
      expect(apiResponse2.status).toBe(401);
    });

    it('should only delete grants belonging to the specified client', async () => {
      // Create a second client
      const request2 = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://other.example.com/callback'],
          client_name: 'Other Client',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const response2 = await provider.fetch(request2, mockEnv, mockCtx);
      const otherClient = await response2.json<any>();

      // Authorize the first client
      await authorizeAndGetTokens('user-1');

      // Authorize the second client manually using the default handler
      const authRequest2 = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${otherClient.client_id}` +
          `&redirect_uri=${encodeURIComponent('https://other.example.com/callback')}&scope=read&state=abc`
      );
      const authResponse2 = await provider.fetch(authRequest2, mockEnv, mockCtx);
      const code2 = new URL(authResponse2.headers.get('Location')!).searchParams.get('code')!;

      const params2 = new URLSearchParams();
      params2.append('grant_type', 'authorization_code');
      params2.append('code', code2);
      params2.append('redirect_uri', 'https://other.example.com/callback');
      params2.append('client_id', otherClient.client_id);
      params2.append('client_secret', otherClient.client_secret);
      const tokenRequest2 = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params2.toString()
      );
      await provider.fetch(tokenRequest2, mockEnv, mockCtx);

      // Verify we have 2 grants total
      const grantsBefore = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsBefore.keys.length).toBe(2);

      // Delete only the first client
      await mockEnv.OAUTH_PROVIDER!.deleteClient(clientId);

      // Only the second client's grant should remain
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(1);
      const remainingGrant = await mockEnv.OAUTH_KV.get(grantsAfter.keys[0].name, { type: 'json' });
      expect(remainingGrant.clientId).toBe(otherClient.client_id);

      // Second client should still exist
      const otherClientData = await mockEnv.OAUTH_KV.get(`client:${otherClient.client_id}`, { type: 'json' });
      expect(otherClientData).not.toBeNull();
    });

    it('should handle deleting a client with no grants', async () => {
      // Delete the client that has no grants yet
      await mockEnv.OAUTH_PROVIDER!.deleteClient(clientId);

      const clientData = await mockEnv.OAUTH_KV.get(`client:${clientId}`, { type: 'json' });
      expect(clientData).toBeNull();
    });

    it('should handle deleting a non-existent client gracefully', async () => {
      // Should not throw
      await mockEnv.OAUTH_PROVIDER!.deleteClient('non-existent-client-id');
    });
  });

  describe('purgeExpiredData', () => {
    let provider: OAuthProvider<TestEnv>;
    const redirectUri = 'https://client.example.com/callback';

    beforeEach(() => {
      provider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: undefined,
      });
    });

    async function initHelpers() {
      const initRequest = createMockRequest('https://example.com/');
      await provider.fetch(initRequest, mockEnv, mockCtx);
    }

    async function registerClient(): Promise<{ clientId: string; clientSecret: string }> {
      const request = createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [redirectUri],
          client_name: 'Purge Test Client',
          token_endpoint_auth_method: 'client_secret_post',
        })
      );
      const response = await provider.fetch(request, mockEnv, mockCtx);
      const client = await response.json<any>();
      return { clientId: client.client_id, clientSecret: client.client_secret };
    }

    async function authorizeClient(clientId: string, clientSecret: string, userId: string = 'test-user-123') {
      const customHandler = {
        async fetch(request: Request, env: TestEnv, ctx: ExecutionContext) {
          const url = new URL(request.url);
          if (url.pathname === '/authorize') {
            const oauthReqInfo = await env.OAUTH_PROVIDER!.parseAuthRequest(request);
            const { redirectTo } = await env.OAUTH_PROVIDER!.completeAuthorization({
              request: oauthReqInfo,
              userId,
              metadata: { test: true },
              scope: oauthReqInfo.scope,
              props: { userId },
              revokeExistingGrants: false,
            });
            return Response.redirect(redirectTo, 302);
          }
          return new Response('Default handler', { status: 200 });
        },
      };

      const customProvider = new OAuthProvider({
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: customHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        clientRegistrationEndpoint: '/oauth/register',
        refreshTokenTTL: undefined,
      });

      const authRequest = createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read%20write&state=abc`
      );
      const authResponse = await customProvider.fetch(authRequest, mockEnv, mockCtx);
      const code = new URL(authResponse.headers.get('Location')!).searchParams.get('code')!;

      const params = new URLSearchParams();
      params.append('grant_type', 'authorization_code');
      params.append('code', code);
      params.append('redirect_uri', redirectUri);
      params.append('client_id', clientId);
      params.append('client_secret', clientSecret);

      const tokenRequest = createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      );
      const tokenResponse = await customProvider.fetch(tokenRequest, mockEnv, mockCtx);
      return tokenResponse.json<any>();
    }

    it('should return done:true and zero counts when namespace is empty', async () => {
      await initHelpers();
      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsChecked).toBe(0);
      expect(result.grantsPurged).toBe(0);
      expect(result.tokensChecked).toBe(0);
      expect(result.tokensPurged).toBe(0);
      expect(result.done).toBe(true);
    });

    it('should not purge healthy grants', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);

      const grantsBefore = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsBefore.keys.length).toBe(1);

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsChecked).toBe(1);
      expect(result.grantsPurged).toBe(0);
      expect(result.done).toBe(true);

      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(1);
    });

    it('should purge orphaned grants when client is deleted directly from KV', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret, 'user-1');
      await authorizeClient(clientId, clientSecret, 'user-2');

      // Delete the client directly from KV (bypassing deleteClient cascade)
      await mockEnv.OAUTH_KV.delete(`client:${clientId}`);

      const grantsBefore = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsBefore.keys.length).toBe(2);

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsChecked).toBe(2);
      expect(result.grantsPurged).toBe(2);
      expect(result.done).toBe(true);

      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(0);
    });

    it('should also clean up tokens when purging orphaned grants', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);

      const tokensBefore = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensBefore.keys.length).toBe(1);

      // Delete client directly from KV
      await mockEnv.OAUTH_KV.delete(`client:${clientId}`);

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsPurged).toBe(1);

      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(0);
    });

    it('should purge expired grants as defense-in-depth', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);

      // Manually set grant expiresAt to the past (simulating KV TTL not firing)
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grantData = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      grantData.expiresAt = Math.floor(Date.now() / 1000) - 100;
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grantData));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsChecked).toBe(1);
      expect(result.grantsPurged).toBe(1);
      expect(result.done).toBe(true);
    });

    it('should not purge grants whose expiresAt is in the future', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);

      // Set expiresAt to the future
      const grantEntries = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      const grantKey = grantEntries.keys[0].name;
      const grantData = await mockEnv.OAUTH_KV.get(grantKey, { type: 'json' });
      grantData.expiresAt = Math.floor(Date.now() / 1000) + 86400;
      await mockEnv.OAUTH_KV.put(grantKey, JSON.stringify(grantData));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsPurged).toBe(0);
    });

    it('should only purge grants for the deleted client, not others', async () => {
      await initHelpers();
      const client1 = await registerClient();
      const client2 = await registerClient();
      await authorizeClient(client1.clientId, client1.clientSecret);
      await authorizeClient(client2.clientId, client2.clientSecret);

      // Delete only client1 directly from KV
      await mockEnv.OAUTH_KV.delete(`client:${client1.clientId}`);

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsPurged).toBe(1);

      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(1);
      const remainingGrant = await mockEnv.OAUTH_KV.get(grantsAfter.keys[0].name, { type: 'json' });
      expect(remainingGrant.clientId).toBe(client2.clientId);
    });

    it('should not purge grants for CIMD clients', async () => {
      await initHelpers();

      // Manually insert a grant with a CIMD-style client ID (HTTPS URL)
      const cimdGrant = {
        id: 'cimd-grant-1',
        clientId: 'https://app.example.com/.well-known/oauth-client',
        userId: 'cimd-user',
        scope: ['read'],
        metadata: {},
        encryptedProps: 'encrypted',
        createdAt: Math.floor(Date.now() / 1000),
      };
      await mockEnv.OAUTH_KV.put(`grant:cimd-user:cimd-grant-1`, JSON.stringify(cimdGrant));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      // Grant should be checked but NOT purged (CIMD client not in KV is normal)
      expect(result.grantsChecked).toBe(1);
      expect(result.grantsPurged).toBe(0);

      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(1);
    });

    it('should purge CIMD client grants if they are expired', async () => {
      await initHelpers();

      const cimdGrant = {
        id: 'cimd-grant-expired',
        clientId: 'https://app.example.com/.well-known/oauth-client',
        userId: 'cimd-user',
        scope: ['read'],
        metadata: {},
        encryptedProps: 'encrypted',
        createdAt: Math.floor(Date.now() / 1000) - 200,
        expiresAt: Math.floor(Date.now() / 1000) - 100,
      };
      await mockEnv.OAUTH_KV.put(`grant:cimd-user:cimd-grant-expired`, JSON.stringify(cimdGrant));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.grantsPurged).toBe(1);
    });

    it('should respect batchSize and return done:false when budget is exhausted', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();

      // Create 5 grants
      for (let i = 0; i < 5; i++) {
        await authorizeClient(clientId, clientSecret, `user-${i}`);
      }

      // Delete the client to make all grants orphaned
      await mockEnv.OAUTH_KV.delete(`client:${clientId}`);

      // Purge with batchSize of 2
      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({ batchSize: 2 });

      expect(result.grantsChecked).toBe(2);
      expect(result.grantsPurged).toBe(2);
      expect(result.done).toBe(false);

      // 3 grants should remain
      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(3);
    });

    it('should converge to done:true over multiple invocations', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();

      for (let i = 0; i < 5; i++) {
        await authorizeClient(clientId, clientSecret, `user-${i}`);
      }
      await mockEnv.OAUTH_KV.delete(`client:${clientId}`);

      // First batch: purge 3
      const result1 = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({ batchSize: 3 });
      expect(result1.grantsPurged).toBe(3);
      expect(result1.done).toBe(false);

      // Second batch, resumed after the three it deleted: KV cursors continue after a key, so the
      // deletions don't shift the remaining two out of reach.
      const result2 = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({ batchSize: 3, cursor: result1.cursor });
      expect(result2.grantsPurged).toBe(2);
      expect(result2.done).toBe(true);

      const grantsAfter = await mockEnv.OAUTH_KV.list({ prefix: 'grant:' });
      expect(grantsAfter.keys.length).toBe(0);
    });

    it('resumes from the cursor, so live grants ahead of an orphan never stall the sweep', async () => {
      await initHelpers();
      const live = await registerClient();
      for (let i = 0; i < 5; i++) await authorizeClient(live.clientId, live.clientSecret, `live-${i}`);
      const doomed = await registerClient();
      await authorizeClient(doomed.clientId, doomed.clientSecret, 'orphan-user');
      await mockEnv.OAUTH_KV.delete(`client:${doomed.clientId}`);
      const now = Math.floor(Date.now() / 1000);
      await mockEnv.OAUTH_KV.put(
        'token:ghost-user:ghost-grant:ghost-token',
        JSON.stringify({
          id: 'ghost-token',
          grantId: 'ghost-grant',
          userId: 'ghost-user',
          createdAt: now,
          expiresAt: now + 3600,
          wrappedEncryptionKey: 'key',
          scope: [],
          grant: { clientId: 'gone', scope: [], encryptedProps: 'data' },
        })
      );

      // Without a cursor every run re-checked the same first three grants and never reached the rest.
      let cursor: string | undefined;
      const runs = [];
      do {
        const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({ batchSize: 3, cursor });
        runs.push(result);
        cursor = result.cursor;
        expect(result.done).toBe(cursor === undefined);
      } while (cursor !== undefined && runs.length < 10);

      expect(runs[runs.length - 1].done).toBe(true);
      expect(runs.reduce((sum, run) => sum + run.grantsPurged, 0)).toBe(1);
      expect(runs.reduce((sum, run) => sum + run.tokensPurged, 0)).toBeGreaterThanOrEqual(1);
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:orphan-user:' })).keys).toHaveLength(0);
      expect(await mockEnv.OAUTH_KV.get('token:ghost-user:ghost-grant:ghost-token')).toBeNull();
      expect((await mockEnv.OAUTH_KV.list({ prefix: 'grant:live-' })).keys).toHaveLength(5);

      await expect(mockEnv.OAUTH_PROVIDER!.purgeExpiredData({ cursor: 'somewhere' })).rejects.toThrow(
        'Invalid purgeExpiredData cursor'
      );
    });

    it('should purge orphaned tokens whose grant no longer exists', async () => {
      await initHelpers();

      // Manually insert an orphaned token (no corresponding grant)
      const orphanedToken = {
        id: 'orphan-token-id',
        grantId: 'deleted-grant',
        userId: 'some-user',
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        wrappedEncryptionKey: 'key',
        scope: ['read'],
        grant: { clientId: 'deleted-client', scope: ['read'], encryptedProps: 'data' },
      };
      await mockEnv.OAUTH_KV.put(`token:some-user:deleted-grant:orphan-token-id`, JSON.stringify(orphanedToken));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.tokensChecked).toBe(1);
      expect(result.tokensPurged).toBe(1);
      expect(result.done).toBe(true);

      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(0);
    });

    it('should not purge tokens whose grant still exists', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);

      const tokensBefore = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensBefore.keys.length).toBe(1);

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      expect(result.tokensChecked).toBe(1);
      expect(result.tokensPurged).toBe(0);

      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(1);
    });

    it('should skip grant sweep when purgeOrphanedGrants and purgeExpiredGrants are false', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();
      await authorizeClient(clientId, clientSecret);
      await mockEnv.OAUTH_KV.delete(`client:${clientId}`);

      // Insert an orphaned token
      const orphanedToken = {
        id: 'orphan-id',
        grantId: 'no-grant',
        userId: 'some-user',
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        wrappedEncryptionKey: 'key',
        scope: ['read'],
        grant: { clientId: 'x', scope: ['read'], encryptedProps: 'data' },
      };
      await mockEnv.OAUTH_KV.put(`token:some-user:no-grant:orphan-id`, JSON.stringify(orphanedToken));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({
        purgeOrphanedGrants: false,
        purgeExpiredGrants: false,
      });

      // Grant sweep should be skipped entirely
      expect(result.grantsChecked).toBe(0);
      expect(result.grantsPurged).toBe(0);
      // Token sweep should still run
      expect(result.tokensChecked).toBe(2); // 1 real token + 1 orphaned
      expect(result.tokensPurged).toBe(1); // only orphaned one
    });

    it('should skip token sweep when purgeOrphanedTokens is false', async () => {
      await initHelpers();

      // Insert an orphaned token
      const orphanedToken = {
        id: 'orphan-id',
        grantId: 'no-grant',
        userId: 'some-user',
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        wrappedEncryptionKey: 'key',
        scope: ['read'],
        grant: { clientId: 'x', scope: ['read'], encryptedProps: 'data' },
      };
      await mockEnv.OAUTH_KV.put(`token:some-user:no-grant:orphan-id`, JSON.stringify(orphanedToken));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData({
        purgeOrphanedTokens: false,
      });

      expect(result.tokensChecked).toBe(0);
      expect(result.tokensPurged).toBe(0);
      expect(result.done).toBe(true);

      // Orphaned token should still be there
      const tokensAfter = await mockEnv.OAUTH_KV.list({ prefix: 'token:' });
      expect(tokensAfter.keys.length).toBe(1);
    });

    it('should cache client lookups across multiple grants for the same client', async () => {
      await initHelpers();
      const { clientId, clientSecret } = await registerClient();

      // Create multiple grants for the same client
      await authorizeClient(clientId, clientSecret, 'user-1');
      await authorizeClient(clientId, clientSecret, 'user-2');
      await authorizeClient(clientId, clientSecret, 'user-3');

      // Spy on KV get to count client lookups
      const originalGet = mockEnv.OAUTH_KV.get.bind(mockEnv.OAUTH_KV);
      let clientLookups = 0;
      mockEnv.OAUTH_KV.get = async (key: string, options?: any) => {
        if (key.startsWith('client:')) clientLookups++;
        return originalGet(key, options);
      };

      await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      // Should only look up the client once (cached for subsequent grants)
      expect(clientLookups).toBe(1);
    });

    it('should work when called via OAuthProvider.purgeExpiredData', async () => {
      await initHelpers();

      // Insert an orphaned grant
      const orphanedGrant = {
        id: 'orphan-grant',
        clientId: 'deleted-client',
        userId: 'some-user',
        scope: ['read'],
        metadata: {},
        encryptedProps: 'encrypted',
        createdAt: Math.floor(Date.now() / 1000),
      };
      await mockEnv.OAUTH_KV.put(`grant:some-user:orphan-grant`, JSON.stringify(orphanedGrant));

      // Call via OAuthProvider class (not OAuthHelpers)
      const result = await provider.purgeExpiredData(mockEnv);

      expect(result.grantsPurged).toBe(1);
      expect(result.done).toBe(true);
    });

    it('should handle grants with colons in userId', async () => {
      await initHelpers();

      // Insert a grant with colons in the userId
      const grant = {
        id: 'grant-with-colons',
        clientId: 'deleted-client',
        userId: 'oauth2|provider|12345',
        scope: ['read'],
        metadata: {},
        encryptedProps: 'encrypted',
        createdAt: Math.floor(Date.now() / 1000),
      };
      await mockEnv.OAUTH_KV.put(`grant:oauth2|provider|12345:grant-with-colons`, JSON.stringify(grant));

      const result = await mockEnv.OAUTH_PROVIDER!.purgeExpiredData();

      // Should purge the orphaned grant using grantData.id and grantData.userId
      expect(result.grantsPurged).toBe(1);
      expect(result.done).toBe(true);
    });
  });
});

describe('functional authorization-server and resource-server composition', () => {
  const issuer = 'https://auth.example.com';
  const calendarResource = 'https://calendar.example.com/mcp';
  const driveResource = 'https://drive.example.com/mcp';
  let env: TestEnv;
  let ctx: MockExecutionContext;

  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
  });

  function resourceHandler(name: string) {
    return {
      fetch(_request: Request, _env: TestEnv, executionContext: ExecutionContext) {
        return Response.json({ name, props: (executionContext as MockExecutionContext).props });
      },
    };
  }

  /** Host a resource in the same Worker: the resource server validates against the local authorization server. */
  function host(
    authorizationServer: OAuthAuthorizationServer<TestEnv>,
    resourceMetadata: Partial<OAuthResourceMetadata> & { resource: string },
    name: string
  ) {
    return new OAuthResourceServer<TestEnv, any>({
      resourceMetadata: { authorization_servers: [issuer], ...resourceMetadata },
      validateToken: (env) => (resource, token) => authorizationServer.validateToken(resource, token, env),
      handler: resourceHandler(name),
    });
  }

  function createRoles(policy: { defaultResource?: string; legacyGrantResource?: string } = {}) {
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource, driveResource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read', 'drive:read'],
      ...policy,
    });
    const calendar = host(
      authorizationServer,
      { resource: calendarResource, scopes_supported: ['calendar:read'], resource_name: 'Calendar MCP' },
      'calendar'
    );
    const drive = host(
      authorizationServer,
      { resource: driveResource, scopes_supported: ['drive:read'], resource_name: 'Drive MCP' },
      'drive'
    );
    return { authorizationServer, calendar, drive };
  }

  async function registerClient(authorizationServer: OAuthAuthorizationServer<TestEnv>) {
    const response = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          token_endpoint_auth_method: 'client_secret_post',
        })
      ),
      env,
      ctx
    );
    expect(response.status).toBe(201);
    return response.json<any>();
  }

  async function authorize(
    authorizationServer: OAuthAuthorizationServer<TestEnv>,
    client: any,
    resources: string[] = []
  ): Promise<string> {
    const url = new URL(`${issuer}/authorize`);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', client.client_id);
    url.searchParams.set('redirect_uri', 'https://client.example.com/callback');
    url.searchParams.set('scope', resources[0] === driveResource ? 'drive:read' : 'calendar:read');
    url.searchParams.set('state', 'state');
    for (const resource of resources) url.searchParams.append('resource', resource);
    const oauth = authorizationServer.getOAuthApi(env);
    const request = await oauth.parseAuthRequest(createMockRequest(url.href));
    const { redirectTo } = await oauth.completeAuthorization({
      request,
      userId: 'test-user-123',
      metadata: { testConsent: true },
      scope: request.scope,
      props: { userId: 'test-user-123', username: 'TestUser' },
    });
    return new URL(redirectTo).searchParams.get('code')!;
  }

  async function exchangeCode(
    authorizationServer: OAuthAuthorizationServer<TestEnv>,
    client: any,
    code: string,
    resource?: string
  ) {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: client.client_id,
      client_secret: client.client_secret,
      redirect_uri: 'https://client.example.com/callback',
    });
    if (resource) body.set('resource', resource);
    return authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/token`,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        body.toString()
      ),
      env,
      ctx
    );
  }

  async function issueTokens(authorizationServer: OAuthAuthorizationServer<TestEnv>, client: any, resource?: string) {
    const code = await authorize(authorizationServer, client, resource ? [resource] : []);
    const response = await exchangeCode(authorizationServer, client, code);
    expect(response.status).toBe(200);
    return response.json<any>();
  }

  async function refresh(
    authorizationServer: OAuthAuthorizationServer<TestEnv>,
    client: any,
    refreshToken: string,
    resource?: string
  ) {
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: client.client_id,
      client_secret: client.client_secret,
    });
    if (resource) body.set('resource', resource);
    return authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/token`,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        body.toString()
      ),
      env,
      ctx
    );
  }

  it('publishes one AS and independent metadata for two routed MCP resources', async () => {
    const { authorizationServer, calendar, drive } = createRoles();
    const metadataResponse = await authorizationServer.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`),
      env,
      ctx
    );
    expect(metadataResponse.status).toBe(200);
    await expect(metadataResponse.json()).resolves.toMatchObject({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      protected_resources: [calendarResource, driveResource],
    });

    const metadataPost = await authorizationServer.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`, 'POST'),
      env,
      ctx
    );
    expect(metadataPost.status).toBe(405);
    expect(metadataPost.headers.get('Allow')).toBe('GET, HEAD, OPTIONS');

    const calendarMetadata = await calendar.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp'),
      env,
      ctx
    );
    await expect(calendarMetadata.json()).resolves.toMatchObject({
      resource: calendarResource,
      authorization_servers: [issuer],
      resource_name: 'Calendar MCP',
    });

    const calendarMetadataPost = await calendar.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp', 'POST'),
      env,
      ctx
    );
    expect(calendarMetadataPost.status).toBe(405);
    expect(calendarMetadataPost.headers.get('Allow')).toBe('GET, HEAD, OPTIONS');

    const driveMetadata = await drive.fetch(
      createMockRequest('https://drive.example.com/.well-known/oauth-protected-resource/mcp'),
      env,
      ctx
    );
    await expect(driveMetadata.json()).resolves.toMatchObject({
      resource: driveResource,
      authorization_servers: [issuer],
      resource_name: 'Drive MCP',
    });

    expect(
      (
        await calendar.fetch(
          createMockRequest('https://calendar.example.com/.well-known/oauth-authorization-server'),
          env,
          ctx
        )
      ).status
    ).toBe(404);

    expect(
      (
        await authorizationServer.fetch(
          createMockRequest('https://calendar.example.com/.well-known/oauth-authorization-server'),
          env,
          ctx
        )
      ).status
    ).toBe(404);
  });

  it('answers anything but its own endpoints with 404, and leaves env untouched', async () => {
    const { authorizationServer } = createRoles();
    for (const path of ['/authorize', '/callback', '/']) {
      const response = await authorizationServer.fetch(createMockRequest(`${issuer}${path}`), env, ctx);
      expect(response.status).toBe(404);
    }
    // Only the combined OAuthProvider hands helpers to a defaultHandler through env.
    expect(env.OAUTH_PROVIDER).toBeNull();
  });

  it('removes a path issuer trailing slash when deriving RFC 8414 discovery', async () => {
    const pathIssuer = 'https://auth.example.com/tenant///';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer: pathIssuer,
      resources: [calendarResource],
      authorizeEndpoint: '/tenant/authorize',
      tokenEndpoint: '/tenant/oauth/token',
    });

    const response = await authorizationServer.fetch(
      createMockRequest('https://auth.example.com/.well-known/oauth-authorization-server/tenant'),
      env,
      ctx
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ issuer: pathIssuer });

    expect(
      (
        await authorizationServer.fetch(
          createMockRequest('https://auth.example.com/.well-known/oauth-authorization-server/tenant/'),
          env,
          ctx
        )
      ).status
    ).toBe(404);
  });

  it.each(['https://auth.example.com/x|y', 'https://auth.example.com/x^y'])(
    'rejects an RFC 3986-unsafe issuer %s',
    (unsafeIssuer) => {
      expect(
        () =>
          new OAuthAuthorizationServer<TestEnv>({
            issuer: unsafeIssuer,
            resources: [calendarResource],
          })
      ).toThrow('authorizationServer.issuer');
    }
  );

  it('accepts an http issuer, endpoints, and declared resource on loopback hosts for local development', async () => {
    const localIssuer = 'http://localhost:8787';
    const localResource = 'http://localhost:8788/mcp';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer: localIssuer,
      resources: [localResource],
      authorizeEndpoint: '/authorize',
      tokenEndpoint: 'http://localhost:8787/oauth/token',
    });

    const response = await authorizationServer.fetch(
      createMockRequest('http://localhost:8787/.well-known/oauth-authorization-server'),
      env,
      ctx
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      issuer: localIssuer,
      token_endpoint: 'http://localhost:8787/oauth/token',
      protected_resources: [localResource],
    });

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer: 'http://auth.example.com',
          resources: [calendarResource],
        })
    ).toThrow('authorizationServer.issuer must be a canonical absolute HTTPS URL');

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize',
          tokenEndpoint: 'http://auth.example.com/oauth/token',
        })
    ).toThrow('tokenEndpoint must be an absolute HTTPS URL');
  });

  it('requires secure fragment-free endpoints in the role-based API', () => {
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize',
          tokenEndpoint: 'http://auth.example.com/oauth/token',
        })
    ).toThrow('tokenEndpoint must be an absolute HTTPS URL');

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize#consent',
          tokenEndpoint: '/oauth/token',
        })
    ).toThrow('authorizeEndpoint must not contain a fragment');

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize',
          tokenEndpoint: 'https://user:password@auth.example.com/oauth/token',
        })
    ).toThrow('tokenEndpoint must be an absolute HTTPS URL');
  });

  it('rejects exact collisions between provider-owned AS endpoints', () => {
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth',
          clientRegistrationEndpoint: '/oauth',
        })
    ).toThrow('clientRegistrationEndpoint must not collide with tokenEndpoint');

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/.well-known/oauth-authorization-server',
        })
    ).toThrow('tokenEndpoint must not collide with the authorization server metadata endpoint');

    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          clientRegistrationEndpoint: '/.well-known/oauth-authorization-server',
        })
    ).toThrow('clientRegistrationEndpoint must not collide with the authorization server metadata endpoint');

    // Metadata is served whatever the query, so a static query doesn't set an endpoint apart.
    for (const option of ['tokenEndpoint', 'clientRegistrationEndpoint', 'authorizeEndpoint']) {
      expect(
        () =>
          new OAuthAuthorizationServer<TestEnv>({
            issuer,
            resources: [calendarResource],
            [option]: '/.well-known/oauth-authorization-server?tenant=acme',
          })
      ).toThrow(`${option} must not collide with the authorization server metadata endpoint`);
    }
    // The token endpoint accepts added query parameters, so an endpoint that is the token endpoint
    // plus a query would only ever reach the token endpoint.
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          clientRegistrationEndpoint: '/oauth/token?register=1',
        })
    ).toThrow('clientRegistrationEndpoint must not collide with tokenEndpoint');
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/oauth/token',
        })
    ).toThrow('authorizeEndpoint must not collide with tokenEndpoint');
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          issuer,
          resources: [calendarResource],
          authorizeEndpoint: '/oauth/register',
          clientRegistrationEndpoint: '/oauth/register',
        })
    ).toThrow('authorizeEndpoint must not collide with clientRegistrationEndpoint');
  });

  it('defaults its endpoints under the issuer, a path issuer included, and honours explicit ones', async () => {
    const tenantIssuer = 'https://auth.example.com/tenant';
    const tenant = new OAuthAuthorizationServer<TestEnv>({ issuer: tenantIssuer, resources: [calendarResource] });
    const metadata = await tenant.fetch(
      createMockRequest('https://auth.example.com/.well-known/oauth-authorization-server/tenant'),
      env,
      ctx
    );
    await expect(metadata.json()).resolves.toMatchObject({
      issuer: tenantIssuer,
      authorization_endpoint: `${tenantIssuer}/authorize`,
      token_endpoint: `${tenantIssuer}/oauth/token`,
      revocation_endpoint: `${tenantIssuer}/oauth/token`,
    });
    // parseAuthRequest() accepts requests only where the endpoint is advertised, so a route on
    // another path fails on its first request.
    const oauth = tenant.getOAuthApi(env);
    const client = await oauth.createClient({
      redirectUris: ['https://client.example.com/callback'],
      tokenEndpointAuthMethod: 'client_secret_post',
    });
    const query = `?response_type=code&client_id=${client.clientId}&redirect_uri=${encodeURIComponent('https://client.example.com/callback')}`;
    await expect(oauth.parseAuthRequest(createMockRequest(`${tenantIssuer}/authorize${query}`))).resolves.toMatchObject(
      {
        clientId: client.clientId,
      }
    );
    await expect(oauth.parseAuthRequest(createMockRequest(`${issuer}/authorize${query}`))).rejects.toMatchObject({
      description: 'Authorization request was sent to an unconfigured endpoint',
    });

    const custom = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource],
      authorizeEndpoint: '/oauth2/auth',
      tokenEndpoint: '/oauth2/token',
    });
    const customMetadata = await custom.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`),
      env,
      ctx
    );
    await expect(customMetadata.json()).resolves.toMatchObject({
      authorization_endpoint: `${issuer}/oauth2/auth`,
      token_endpoint: `${issuer}/oauth2/token`,
    });
  });

  it('retains static authorization queries and distinguishes same-path AS endpoints', async () => {
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource],
      authorizeEndpoint: '/authorize?tenant=calendar',
      tokenEndpoint: `${issuer}/oauth?operation=token`,
      clientRegistrationEndpoint: `${issuer}/oauth?operation=register`,
    });
    const oauth = authorizationServer.getOAuthApi(env);
    const client = await oauth.createClient({
      redirectUris: ['https://client.example.com/callback'],
      tokenEndpointAuthMethod: 'client_secret_post',
    });

    const authorizationUrl = new URL(`${issuer}/authorize?tenant=calendar`);
    authorizationUrl.searchParams.set('response_type', 'code');
    authorizationUrl.searchParams.set('client_id', client.clientId);
    authorizationUrl.searchParams.set('redirect_uri', 'https://client.example.com/callback');
    await expect(oauth.parseAuthRequest(createMockRequest(authorizationUrl.href))).resolves.toMatchObject({
      clientId: client.clientId,
      resource: calendarResource,
    });

    authorizationUrl.searchParams.set('tenant', 'drive');
    await expect(oauth.parseAuthRequest(createMockRequest(authorizationUrl.href))).rejects.toMatchObject({
      description: 'Authorization request was sent to an unconfigured endpoint',
    });

    authorizationUrl.searchParams.delete('tenant');
    authorizationUrl.searchParams.append('tenant', 'drive');
    authorizationUrl.searchParams.append('tenant', 'calendar');
    await expect(oauth.parseAuthRequest(createMockRequest(authorizationUrl.href))).rejects.toMatchObject({
      description: 'Authorization request was sent to an unconfigured endpoint',
    });

    const registrationResponse = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth?operation=register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          token_endpoint_auth_method: 'none',
        })
      ),
      env,
      ctx
    );
    expect(registrationResponse.status).toBe(201);

    const missingQueryResponse = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ redirect_uris: ['https://client.example.com/callback'] })
      ),
      env,
      ctx
    );
    expect(missingQueryResponse.status).toBe(404);
  });

  it('snapshots protected-resource metadata during registration', async () => {
    const resourceMetadata = {
      resource: calendarResource,
      authorization_servers: [issuer],
      scopes_supported: ['calendar:read'],
    };
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource],
    });
    const calendar = host(authorizationServer, resourceMetadata, 'calendar');

    resourceMetadata.resource = 'https://mutated.example.com/mcp';
    resourceMetadata.authorization_servers.push('https://mutated.example.com');
    resourceMetadata.scopes_supported.push('mutated:scope');

    const serverMetadata = await authorizationServer.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`),
      env,
      ctx
    );
    await expect(serverMetadata.json()).resolves.toMatchObject({ protected_resources: [calendarResource] });

    const resourceResponse = await calendar.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp'),
      env,
      ctx
    );
    await expect(resourceResponse.json()).resolves.toMatchObject({
      resource: calendarResource,
      authorization_servers: [issuer],
      scopes_supported: ['calendar:read'],
    });
  });

  it('serves an explicitly configured token endpoint on another origin', async () => {
    const tokenEndpoint = 'https://tokens.example.com/oauth/token';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource],
      authorizeEndpoint: '/authorize',
      tokenEndpoint,
    });

    const metadata = await authorizationServer.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`),
      env,
      ctx
    );
    await expect(metadata.json()).resolves.toMatchObject({ issuer, token_endpoint: tokenEndpoint });

    const tokenResponse = await authorizationServer.fetch(
      createMockRequest(
        tokenEndpoint,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        'grant_type=authorization_code'
      ),
      env,
      ctx
    );
    expect(tokenResponse.status).toBe(401);
    await expect(tokenResponse.json()).resolves.toMatchObject({ error: 'invalid_client' });
  });

  it('binds each grant to one resource and rejects it at the other MCP server', async () => {
    const { authorizationServer, calendar, drive } = createRoles();
    const client = await registerClient(authorizationServer);
    const calendarTokens = await issueTokens(authorizationServer, client, calendarResource);
    await expect(
      authorizationServer.validateToken(calendarResource, calendarTokens.access_token, env)
    ).resolves.toMatchObject({ audience: calendarResource, clientId: client.client_id });
    await expect(
      authorizationServer.validateToken(driveResource, calendarTokens.access_token, env)
    ).resolves.toBeNull();

    const calendarResponse = await calendar.fetch(
      createMockRequest(calendarResource, 'GET', { Authorization: `Bearer ${calendarTokens.access_token}` }),
      env,
      ctx
    );
    expect(calendarResponse.status).toBe(200);
    await expect(calendarResponse.json()).resolves.toMatchObject({ name: 'calendar' });

    const replayAtDrive = await drive.fetch(
      createMockRequest(driveResource, 'GET', { Authorization: `Bearer ${calendarTokens.access_token}` }),
      env,
      ctx
    );
    expect(replayAtDrive.status).toBe(401);

    const driveTokens = await issueTokens(authorizationServer, client, driveResource);
    expect(
      (
        await drive.fetch(
          createMockRequest(driveResource, 'GET', { Authorization: `Bearer ${driveTokens.access_token}` }),
          env,
          ctx
        )
      ).status
    ).toBe(200);

    // Authorizing Drive must not replace the same user's Calendar grant.
    expect(
      (
        await calendar.fetch(
          createMockRequest(calendarResource, 'GET', { Authorization: `Bearer ${calendarTokens.access_token}` }),
          env,
          ctx
        )
      ).status
    ).toBe(200);
  });

  it('requires one resource in an ambiguous authorization request', async () => {
    const { authorizationServer } = createRoles();
    const client = await registerClient(authorizationServer);

    await expect(authorize(authorizationServer, client)).rejects.toMatchObject({ code: 'invalid_target' });
    await expect(authorize(authorizationServer, client, [calendarResource, driveResource])).rejects.toMatchObject({
      code: 'invalid_target',
    });
    await expect(authorize(authorizationServer, client, ['https://unknown.example.com/mcp'])).rejects.toMatchObject({
      code: 'invalid_target',
    });
  });

  it('supports an explicit compatibility default for clients that omit resource', async () => {
    const { authorizationServer, calendar } = createRoles({ defaultResource: calendarResource });
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client);
    expect(tokens.resource).toBe(calendarResource);
    expect(
      (
        await calendar.fetch(
          createMockRequest(calendarResource, 'GET', { Authorization: `Bearer ${tokens.access_token}` }),
          env,
          ctx
        )
      ).status
    ).toBe(200);
  });

  it('migrates an unbound old grant only to the server-selected legacy resource', async () => {
    const { authorizationServer } = createRoles({ legacyGrantResource: calendarResource });
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    const grantPage = await env.OAUTH_KV.list({ prefix: 'grant:' });
    expect(grantPage.keys).toHaveLength(1);
    const grantKey = grantPage.keys[0].name;
    const legacyGrant = (await env.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
    delete legacyGrant.resource;
    await env.OAUTH_KV.put(grantKey, JSON.stringify(legacyGrant));

    const attemptedSwitch = await refresh(authorizationServer, client, tokens.refresh_token, driveResource);
    expect(attemptedSwitch.status).toBe(400);
    await expect(env.OAUTH_KV.get(grantKey, { type: 'json' })).resolves.not.toHaveProperty('resource');

    const migrated = await refresh(authorizationServer, client, tokens.refresh_token);
    expect(migrated.status).toBe(200);
    await expect(migrated.json()).resolves.toMatchObject({ resource: calendarResource });
    await expect(env.OAUTH_KV.get(grantKey, { type: 'json' })).resolves.toMatchObject({
      resource: calendarResource,
    });
  });

  it('keeps an old unbound access token working only at the server-selected legacy resource', async () => {
    const { authorizationServer } = createRoles({ legacyGrantResource: calendarResource });
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    const tokenKey = (await env.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
    const oldToken = (await env.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
    delete oldToken.audience;
    await env.OAUTH_KV.put(tokenKey, JSON.stringify(oldToken));

    await expect(authorizationServer.validateToken(calendarResource, tokens.access_token, env)).resolves.toMatchObject({
      audience: calendarResource,
    });
    await expect(authorizationServer.validateToken(driveResource, tokens.access_token, env)).resolves.toBeNull();

    const { authorizationServer: withoutMigrationTarget } = createRoles();
    await expect(withoutMigrationTarget.validateToken(calendarResource, tokens.access_token, env)).resolves.toBeNull();
  });

  it('validates the resource registry and policy options at construction', async () => {
    const base = { issuer };
    expect(() => new OAuthAuthorizationServer<TestEnv>({ ...base, resources: [] })).toThrow(
      'resources must list at least one canonical protected resource identifier'
    );
    expect(
      () => new OAuthAuthorizationServer<TestEnv>({ ...base, resources: [calendarResource, calendarResource] })
    ).toThrow('resources must be unique');
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          ...base,
          resources: [calendarResource, driveResource],
          defaultResource: 'https://calendar.example.com/typo',
        })
    ).toThrow('defaultResource must name one of the configured protected resources');
    expect(
      () =>
        new OAuthAuthorizationServer<TestEnv>({
          ...base,
          resources: [calendarResource, driveResource],
          legacyGrantResource: 'https://drive.example.com/typo',
        })
    ).toThrow('legacyGrantResource must name one of the configured protected resources');

    expect(
      () => new OAuthAuthorizationServer<TestEnv>({ ...base, resources: [calendarResource, `${calendarResource}`] })
    ).toThrow(`resources must be unique; duplicate ${calendarResource}`);

    // A resource the server does not declare is refused when a resource server asks about it.
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({ ...base, resources: [calendarResource] });
    await expect(authorizationServer.validateToken(driveResource, 'any-token', env)).rejects.toThrow(
      'resource must name one registered protected resource'
    );
  });

  it('hosts a declared resource in the same Worker and validates against the local server', async () => {
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource, driveResource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read', 'drive:read'],
    });
    const surface = host(
      authorizationServer,
      { resource: calendarResource, scopes_supported: ['calendar:read'], resource_name: 'Calendar MCP' },
      'calendar'
    );

    const metadata = await surface.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp'),
      env,
      ctx
    );
    await expect(metadata.json()).resolves.toMatchObject({
      resource: calendarResource,
      authorization_servers: [issuer],
      scopes_supported: ['calendar:read'],
      resource_name: 'Calendar MCP',
    });

    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    await expect(authorizationServer.validateToken(calendarResource, tokens.access_token, env)).resolves.toMatchObject({
      audience: calendarResource,
    });
    await expect(authorizationServer.validateToken(driveResource, tokens.access_token, env)).resolves.toBeNull();
  });

  it('accepts the Bearer scheme case-insensitively at a hosted resource', async () => {
    const { authorizationServer, calendar } = createRoles();
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    for (const scheme of ['Bearer', 'bearer', 'BEARER']) {
      const response = await calendar.fetch(
        createMockRequest(calendarResource, 'GET', { Authorization: `${scheme} ${tokens.access_token}` }),
        env,
        ctx
      );
      expect(response.status).toBe(200);
    }
    const wrongScheme = await calendar.fetch(
      createMockRequest(calendarResource, 'GET', { Authorization: `Basic ${tokens.access_token}` }),
      env,
      ctx
    );
    expect(wrongScheme.status).toBe(401);
  });

  it('hosts resources that share a path and differ only by query', async () => {
    const tenantA = 'https://calendar.example.com/mcp?tenant=a';
    const tenantB = 'https://calendar.example.com/mcp?tenant=b';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [tenantA, tenantB],
    });
    const a = host(authorizationServer, { resource: tenantA }, 'a');
    const b = host(authorizationServer, { resource: tenantB }, 'b');

    const metadataA = await a.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp?tenant=a'),
      env,
      ctx
    );
    await expect(metadataA.json()).resolves.toMatchObject({ resource: tenantA });
    const metadataB = await b.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp?tenant=b'),
      env,
      ctx
    );
    await expect(metadataB.json()).resolves.toMatchObject({ resource: tenantB });
  });

  it('declares remote audiences without hosting their handlers', async () => {
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource, driveResource],
    });
    const response = await authorizationServer.fetch(
      createMockRequest(`${issuer}/.well-known/oauth-authorization-server`),
      env,
      ctx
    );
    await expect(response.json()).resolves.toMatchObject({
      protected_resources: [calendarResource, driveResource],
    });
  });

  it('fails the refresh of an unbound old grant with invalid_grant when no legacy resource is configured', async () => {
    const { authorizationServer } = createRoles();
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    const grantKey = (await env.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
    const legacyGrant = (await env.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
    delete legacyGrant.resource;
    await env.OAUTH_KV.put(grantKey, JSON.stringify(legacyGrant));
    const stored = await env.OAUTH_KV.get(grantKey);

    // Conformant clients answer invalid_grant with a new authorization.
    const response = await refresh(authorizationServer, client, tokens.refresh_token);
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    expect(await env.OAUTH_KV.get(grantKey)).toBe(stored);
  });

  it('refuses to retarget a bound grant to another registered resource', async () => {
    const { authorizationServer } = createRoles();
    const client = await registerClient(authorizationServer);
    const code = await authorize(authorizationServer, client, [calendarResource]);
    const grantKey = (await env.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
    const beforeExchange = await env.OAUTH_KV.get(grantKey);

    const retargetedExchange = await exchangeCode(authorizationServer, client, code, driveResource);
    expect(retargetedExchange.status).toBe(400);
    await expect(retargetedExchange.json()).resolves.toMatchObject({ error: 'invalid_target' });
    // Neither the code nor the grant was touched.
    expect(await env.OAUTH_KV.get(grantKey)).toBe(beforeExchange);
    const exchanged = await exchangeCode(authorizationServer, client, code, calendarResource);
    expect(exchanged.status).toBe(200);
    const tokens = await exchanged.json<any>();

    const beforeRefresh = await env.OAUTH_KV.get(grantKey);
    const retargetedRefresh = await refresh(authorizationServer, client, tokens.refresh_token, driveResource);
    expect(retargetedRefresh.status).toBe(400);
    await expect(retargetedRefresh.json()).resolves.toMatchObject({ error: 'invalid_target' });
    expect(await env.OAUTH_KV.get(grantKey)).toBe(beforeRefresh);
    expect((await env.OAUTH_KV.list({ prefix: 'token:' })).keys).toHaveLength(1);

    const refreshed = await refresh(authorizationServer, client, tokens.refresh_token, calendarResource);
    expect(refreshed.status).toBe(200);
    await expect(refreshed.json()).resolves.toMatchObject({ resource: calendarResource });
  });

  it('keeps a stored 0.x array audience working only at the registered resource it contains', async () => {
    const { authorizationServer, calendar } = createRoles();
    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, calendarResource);
    const tokenKey = (await env.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
    const oldToken = (await env.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
    const request = () =>
      createMockRequest(calendarResource, 'GET', { Authorization: `Bearer ${tokens.access_token}` });

    oldToken.audience = ['https://other.example.com/mcp', calendarResource];
    await env.OAUTH_KV.put(tokenKey, JSON.stringify(oldToken));
    expect((await calendar.fetch(request(), env, ctx)).status).toBe(200);
    await expect(authorizationServer.validateToken(calendarResource, tokens.access_token, env)).resolves.not.toBeNull();
    await expect(authorizationServer.validateToken(driveResource, tokens.access_token, env)).resolves.toBeNull();

    oldToken.audience = ['https://other.example.com/mcp', 'https://another.example.com/mcp'];
    await env.OAUTH_KV.put(tokenKey, JSON.stringify(oldToken));
    expect((await calendar.fetch(request(), env, ctx)).status).toBe(401);
    await expect(authorizationServer.validateToken(calendarResource, tokens.access_token, env)).resolves.toBeNull();
  });

  it('accepts a bare-origin resource sent back with a trailing slash (RFC 3986 §6.2.3)', async () => {
    const originResource = 'https://origin.example.com';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [originResource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read'],
    });
    const hosted = host(authorizationServer, { resource: originResource }, 'origin');
    const client = await registerClient(authorizationServer);
    // The MCP TypeScript SDK selects the resource with `new URL(...)`, which serializes an
    // empty path as "/".
    const roundTripped = new URL(originResource).href;
    expect(roundTripped).toBe(`${originResource}/`);

    const code = await authorize(authorizationServer, client, [roundTripped]);
    const exchanged = await exchangeCode(authorizationServer, client, code, roundTripped);
    expect(exchanged.status).toBe(200);
    const tokens = await exchanged.json<any>();
    expect(tokens.resource).toBe(originResource);
    const refreshed = await refresh(authorizationServer, client, tokens.refresh_token, roundTripped);
    expect(refreshed.status).toBe(200);
    const served = await hosted.fetch(
      createMockRequest(`${originResource}/anything`, 'GET', { Authorization: `Bearer ${tokens.access_token}` }),
      env,
      ctx
    );
    expect(served.status).toBe(200);
  });

  it('covers path descendants of a query-bearing resource that carry its query', async () => {
    const tenantResource = 'https://tenant.example.com/mcp?tenant=acme';
    const metadataUrl = 'https://tenant.example.com/.well-known/oauth-protected-resource/mcp?tenant=acme';
    const authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [tenantResource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read'],
    });
    const hosted = host(authorizationServer, { resource: tenantResource }, 'tenant');

    // RFC 9728 §5.1: a descendant that carries the resource's query is covered, and it may
    // add parameters of its own.
    for (const url of [
      'https://tenant.example.com/mcp?tenant=acme',
      'https://tenant.example.com/mcp/messages?tenant=acme',
      'https://tenant.example.com/mcp/messages?tenant=acme&sessionId=abc',
    ]) {
      const challenge = await hosted.fetch(createMockRequest(url), env, ctx);
      expect(challenge.status).toBe(401);
      expect(challenge.headers.get('WWW-Authenticate')).toContain(`resource_metadata="${metadataUrl}"`);
    }
    const otherTenant = await hosted.fetch(
      createMockRequest('https://tenant.example.com/mcp/messages?tenant=other'),
      env,
      ctx
    );
    expect(otherTenant.headers.get('WWW-Authenticate') ?? '').not.toContain('resource_metadata=');

    // RFC 9728 §3 fixes the document's origin and path; a cache-busting query does not hide
    // it, while the resource's own query stays required.
    expect((await hosted.fetch(createMockRequest(`${metadataUrl}&cb=1`), env, ctx)).status).toBe(200);
    expect(
      (
        await hosted.fetch(
          createMockRequest('https://tenant.example.com/.well-known/oauth-protected-resource/mcp'),
          env,
          ctx
        )
      ).status
    ).toBe(404);

    const client = await registerClient(authorizationServer);
    const tokens = await issueTokens(authorizationServer, client, tenantResource);
    for (const url of [
      'https://tenant.example.com/mcp?tenant=acme&sessionId=abc',
      'https://tenant.example.com/mcp/messages?tenant=acme&sessionId=abc',
    ]) {
      const served = await hosted.fetch(
        createMockRequest(url, 'GET', { Authorization: `Bearer ${tokens.access_token}` }),
        env,
        ctx
      );
      expect(served.status).toBe(200);
    }
    const wrongTenant = await hosted.fetch(
      createMockRequest('https://tenant.example.com/mcp?tenant=other', 'GET', {
        Authorization: `Bearer ${tokens.access_token}`,
      }),
      env,
      ctx
    );
    expect(wrongTenant.status).not.toBe(200);
  });

  it('serves protected resource metadata regardless of a cache-busting query', async () => {
    const { calendar } = createRoles();
    const response = await calendar.fetch(
      createMockRequest('https://calendar.example.com/.well-known/oauth-protected-resource/mcp?cb=1'),
      env,
      ctx
    );
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ resource: calendarResource });
  });

  it('sends Allow on 405 responses from the token and registration endpoints', async () => {
    const { authorizationServer } = createRoles();
    for (const path of ['/oauth/token', '/oauth/register']) {
      const response = await authorizationServer.fetch(createMockRequest(`${issuer}${path}`, 'GET'), env, ctx);
      expect(response.status).toBe(405);
      expect(response.headers.get('Allow')).toBe('POST, OPTIONS');
    }
  });

  it('rejects a code exchange whose redirect_uri differs from the authorization request', async () => {
    const { authorizationServer } = createRoles();
    const registration = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback', 'https://client.example.com/other'],
          token_endpoint_auth_method: 'client_secret_post',
        })
      ),
      env,
      ctx
    );
    expect(registration.status).toBe(201);
    const client = await registration.json<any>();
    const code = await authorize(authorizationServer, client, [calendarResource]);
    const exchangeWith = (redirectUri: string) =>
      authorizationServer.fetch(
        createMockRequest(
          `${issuer}/oauth/token`,
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            client_id: client.client_id,
            client_secret: client.client_secret,
            redirect_uri: redirectUri,
          }).toString()
        ),
        env,
        ctx
      );

    // Registered, but not the URI the code was delivered to (OAuth 2.1 §4.1.3).
    const mismatched = await exchangeWith('https://client.example.com/other');
    expect(mismatched.status).toBe(400);
    await expect(mismatched.json()).resolves.toMatchObject({
      error: 'invalid_grant',
      error_description: 'redirect_uri does not match the authorization request',
    });
    // The rejection consumed nothing.
    expect((await exchangeWith('https://client.example.com/callback')).status).toBe(200);
  });

  it('keeps the registered-list redirect_uri check for a grant written before the redirect URI was recorded', async () => {
    const { authorizationServer } = createRoles();
    const registration = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback', 'https://client.example.com/other'],
          token_endpoint_auth_method: 'client_secret_post',
        })
      ),
      env,
      ctx
    );
    const client = await registration.json<any>();
    const code = await authorize(authorizationServer, client, [calendarResource]);
    const grantKey = (await env.OAUTH_KV.list({ prefix: 'grant:' })).keys[0].name;
    const oldGrant = (await env.OAUTH_KV.get(grantKey, { type: 'json' })) as Grant;
    delete oldGrant.redirectUri;
    await env.OAUTH_KV.put(grantKey, JSON.stringify(oldGrant));

    const exchanged = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/token`,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          client_id: client.client_id,
          client_secret: client.client_secret,
          redirect_uri: 'https://client.example.com/other',
        }).toString()
      ),
      env,
      ctx
    );
    expect(exchanged.status).toBe(200);
  });
  it('requires any validator to return the single string audience of the resource it serves', async () => {
    const cases: Array<[unknown, number]> = [
      [calendarResource, 200],
      [[calendarResource], 401],
      [['https://other.example.com/mcp', calendarResource], 401],
    ];
    for (const [audience, expectedStatus] of cases) {
      const hosted = new OAuthResourceServer<TestEnv, any>({
        resourceMetadata: { resource: calendarResource, authorization_servers: [issuer] },
        validateToken: () => async () => ({ props: { userId: 'external' }, audience: audience as string }),
        handler: resourceHandler('calendar'),
      });
      const response = await hosted.fetch(
        createMockRequest(calendarResource, 'GET', { Authorization: 'Bearer external-token' }),
        env,
        ctx
      );
      expect(response.status).toBe(expectedStatus);
    }
  });
});

describe('request URL audience check on the combined provider', () => {
  const redirectUri = 'https://client.example.com/callback';
  let env: TestEnv;
  let ctx: MockExecutionContext;

  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
  });

  const defaultHandler = {
    async fetch(request: Request, requestEnv: TestEnv) {
      if (new URL(request.url).pathname !== '/authorize') return new Response('Default handler');
      const oauthReqInfo = await requestEnv.OAUTH_PROVIDER!.parseAuthRequest(request);
      const { redirectTo } = await requestEnv.OAUTH_PROVIDER!.completeAuthorization({
        request: oauthReqInfo,
        userId: 'user-1',
        metadata: {},
        scope: oauthReqInfo.scope,
        props: { userId: 'user-1' },
      });
      return Response.redirect(redirectTo, 302);
    },
  };

  function createProvider() {
    // A path route matches every hostname, so the request URL check is what keeps a token
    // bound to https://example.com/api from being accepted on another origin.
    return new OAuthProvider<TestEnv>({
      apiRoute: '/api/',
      apiHandler: TestApiHandler,
      defaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      resourceMetadata: { resource: 'https://example.com/api' },
    });
  }

  async function issueTokens(provider: OAuthProvider<TestEnv>) {
    const registration = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ redirect_uris: [redirectUri], token_endpoint_auth_method: 'client_secret_post' })
      ),
      env,
      ctx
    );
    expect(registration.status).toBe(201);
    const client = await registration.json<any>();
    const authorization = await provider.fetch(
      createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read&state=abc`
      ),
      env,
      ctx
    );
    expect(authorization.status).toBe(302);
    const code = new URL(authorization.headers.get('Location')!).searchParams.get('code')!;
    const tokenResponse = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/token',
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
          client_id: client.client_id,
          client_secret: client.client_secret,
        }).toString()
      ),
      env,
      ctx
    );
    expect(tokenResponse.status).toBe(200);
    return tokenResponse.json<any>();
  }

  const protectedRequest = (url: string, accessToken: string) =>
    createMockRequest(url, 'GET', { Authorization: `Bearer ${accessToken}` });

  it('rejects an internally issued token presented on another origin of a path route', async () => {
    const provider = createProvider();
    const tokens = await issueTokens(provider);
    expect(
      (await provider.fetch(protectedRequest('https://example.com/api/test', tokens.access_token), env, ctx)).status
    ).toBe(200);

    for (const url of [
      'https://other.example.com/api/test',
      'http://example.com/api/test',
      'https://example.com:8443/api/test',
    ]) {
      const response = await provider.fetch(protectedRequest(url, tokens.access_token), env, ctx);
      expect(response.status).toBe(401);
      expect(response.headers.get('WWW-Authenticate')).toContain('error_description="Invalid audience"');
    }
  });

  it('rejects an absolute API route whose query conflicts with a query-bearing resource at construction', () => {
    const options = {
      apiHandler: TestApiHandler,
      defaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      resourceMetadata: { resource: 'https://example.com/mcp?tenant=a' },
    };
    expect(() => new OAuthProvider<TestEnv>({ ...options, apiRoute: 'https://example.com/mcp?tenant=b' })).toThrow(
      'is not covered by resourceMetadata.resource'
    );
    expect(
      () => new OAuthProvider<TestEnv>({ ...options, apiRoute: 'https://example.com/mcp?tenant=a&v=2' })
    ).not.toThrow();
  });

  it('treats a trailing slash on the resource path as significant for route coverage', () => {
    const options = {
      apiHandler: TestApiHandler,
      defaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      resourceMetadata: { resource: 'https://example.com/mcp/' },
    };
    // A token bound to /mcp/ is rejected at /mcp by the audience check, so a route there is dead.
    expect(() => new OAuthProvider<TestEnv>({ ...options, apiRoute: '/mcp' })).toThrow(
      'is not covered by resourceMetadata.resource'
    );
    expect(() => new OAuthProvider<TestEnv>({ ...options, apiRoute: '/mcp/' })).not.toThrow();
  });

  it('rejects a resource inside the protected-resource metadata namespace at construction', () => {
    expect(
      () =>
        new OAuthProvider<TestEnv>({
          apiRoute: '/.well-known/oauth-protected-resource/service',
          apiHandler: TestApiHandler,
          defaultHandler,
          authorizeEndpoint: '/authorize',
          tokenEndpoint: '/oauth/token',
          resourceMetadata: { resource: 'https://example.com/.well-known/oauth-protected-resource/service' },
        })
    ).toThrow('must not be inside the /.well-known/oauth-protected-resource namespace');
  });

  it('rejects an access token whose stored record has expired', async () => {
    const provider = createProvider();
    const tokens = await issueTokens(provider);
    const tokenKey = (await env.OAUTH_KV.list({ prefix: 'token:' })).keys[0].name;
    const record = (await env.OAUTH_KV.get(tokenKey, { type: 'json' })) as Token;
    record.expiresAt = Math.floor(Date.now() / 1000) - 1;
    await env.OAUTH_KV.put(tokenKey, JSON.stringify(record));

    const response = await provider.fetch(
      protectedRequest('https://example.com/api/test', tokens.access_token),
      env,
      ctx
    );
    expect(response.status).toBe(401);
    expect(response.headers.get('WWW-Authenticate')).toContain('error="invalid_token"');
  });
});

describe('onError.internal coverage across generic error paths', () => {
  type OnErrorInput = Parameters<NonNullable<ConstructorParameters<typeof OAuthProvider>[0]['onError']>>[0];

  let env: ReturnType<typeof createMockEnv>;
  let ctx: MockExecutionContext;
  let captured: OnErrorInput[];

  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
    captured = [];
  });
  afterEach(() => env.OAUTH_KV.clear());

  const last = () => captured[captured.length - 1].internal;
  const REDIRECT = 'https://client.example.com/cb';

  const form = (body: string, headers: Record<string, string> = {}) =>
    createMockRequest(
      'https://example.com/oauth/token',
      'POST',
      { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
      body
    );

  function createProvider(overrides: Record<string, unknown> = {}) {
    return new OAuthProvider({
      apiRoute: ['/api/'],
      apiHandler: TestApiHandler,
      defaultHandler: testDefaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['read', 'write'],
      allowTokenExchangeGrant: true,
      onError: (error) => {
        captured.push(error);
      },
      ...overrides,
    });
  }

  /** Register a confidential client and complete authorization, returning a fresh code. */
  async function authorizationCode(provider: ReturnType<typeof createProvider>) {
    const register = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: 'client_secret_post',
          grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        })
      ),
      env,
      ctx
    );
    const client = await register.json<any>();
    const authorize = await provider.fetch(
      createMockRequest(
        `https://example.com/authorize?response_type=code&client_id=${client.client_id}` +
          `&redirect_uri=${encodeURIComponent(REDIRECT)}&scope=read&state=s`
      ),
      env,
      ctx
    );
    const code = new URL(authorize.headers.get('Location')!).searchParams.get('code')!;
    const credentials = `client_id=${client.client_id}&client_secret=${client.client_secret}`;
    return { code, credentials };
  }

  it.each([
    [
      'a GET to the token endpoint',
      () => createMockRequest('https://example.com/oauth/token', 'GET'),
      { category: 'token-endpoint-request', reason: 'method_not_allowed' },
    ],
    [
      'a JSON token request',
      () => createMockRequest('https://example.com/oauth/token', 'POST', { 'Content-Type': 'application/json' }, '{}'),
      { category: 'token-endpoint-request', reason: 'unsupported_content_type' },
    ],
    [
      'a repeated parameter',
      () => form('grant_type=authorization_code&grant_type=refresh_token'),
      { category: 'token-endpoint-request', reason: 'repeated_parameter', detail: { parameter: 'grant_type' } },
    ],
    [
      'Basic credentials alongside body credentials',
      () => form('client_id=someone', { Authorization: `Basic ${btoa('someone:secret')}` }),
      { category: 'client-authentication', reason: 'multiple_authentication_methods' },
    ],
    [
      'a missing client_id',
      () => form('grant_type=authorization_code'),
      { category: 'client-authentication', reason: 'client_id_missing' },
    ],
    [
      'an unknown client',
      () => form('grant_type=authorization_code&client_id=nope&client_secret=x'),
      { category: 'client-authentication', reason: 'client_not_found' },
    ],
    [
      'a bearer token that does not exist',
      () => createMockRequest('https://example.com/api/x', 'GET', { Authorization: 'Bearer u:g:secret' }),
      { category: 'protected-resource', reason: 'token_not_found' },
    ],
    [
      'a GET to the registration endpoint',
      () => createMockRequest('https://example.com/oauth/register', 'GET'),
      { category: 'client-registration', reason: 'method_not_allowed' },
    ],
    [
      'malformed registration JSON',
      () =>
        createMockRequest(
          'https://example.com/oauth/register',
          'POST',
          { 'Content-Type': 'application/json' },
          '{nope'
        ),
      { category: 'client-registration', reason: 'json_malformed' },
    ],
  ] as const)('tags %s for onError without touching the wire', async (_label, request, internal) => {
    const provider = createProvider();
    const response = await provider.fetch(request(), env, ctx);

    expect(response.ok).toBe(false);
    expect(last()).toEqual(internal);
    // The reason is a server-side slug, never part of the client-visible response.
    expect(await response.clone().text()).not.toContain(internal.reason);
  });

  it('names the exact failed check per grant flow while the wire stays generic', async () => {
    const provider = createProvider();
    const { code, credentials } = await authorizationCode(provider);
    const redeem = (body: string) => provider.fetch(form(body), env, ctx);

    await redeem(`grant_type=authorization_code&${credentials}`);
    expect(last()).toEqual({ category: 'authorization-code-grant', reason: 'code_missing' });

    await redeem(`grant_type=password&${credentials}`);
    expect(last()).toEqual({ category: 'token-endpoint-request', reason: 'grant_type_not_supported' });

    // RFC 8707: a resource the server does not host. Audience resolution runs before the
    // code is consumed, so the same code stays redeemable below.
    await redeem(
      `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}` +
        `&resource=${encodeURIComponent('https://other.example/api')}&${credentials}`
    );
    expect(last()).toEqual({ category: 'resource-indicator', reason: 'resource_not_configured' });

    const issued = await redeem(
      `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${credentials}`
    );
    expect(issued.status).toBe(200);
    const tokens = await issued.json<any>();

    await redeem(`grant_type=refresh_token&refresh_token=garbage&${credentials}`);
    expect(last()).toEqual({ category: 'refresh-token-grant', reason: 'refresh_token_malformed' });

    await redeem(`grant_type=refresh_token&refresh_token=user:grant:wrong&${credentials}`);
    expect(last()).toEqual({ category: 'refresh-token-grant', reason: 'grant_not_found' });

    // A real grant presented with the wrong token half: distinguishable from a missing grant
    // internally, identical invalid_grant on the wire.
    const [userId, grantId] = (tokens.refresh_token as string).split(':');
    await redeem(`grant_type=refresh_token&refresh_token=${userId}:${grantId}:wrong&${credentials}`);
    expect(last()).toEqual({ category: 'refresh-token-grant', reason: 'refresh_token_mismatch' });

    await redeem(`grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:token-exchange')}&${credentials}`);
    expect(last()).toEqual({ category: 'token-exchange-grant', reason: 'subject_token_missing' });

    // The same grant type from a client that did not register it: a server capability miss
    // and a client registration miss are different internal reasons behind similar wires.
    const plain = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: 'client_secret_post' })
      ),
      env,
      ctx
    );
    const plainClient = await plain.json<any>();
    await redeem(
      `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:token-exchange')}` +
        `&client_id=${plainClient.client_id}&client_secret=${plainClient.client_secret}`
    );
    expect(last()).toEqual({ category: 'token-endpoint-request', reason: 'grant_type_not_registered' });

    // Another exchange-capable client presenting client A's token: the library's own
    // rejection, not a callback's, and tagged as such (no tokenExchangeCallback is configured).
    const clientB = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: 'client_secret_post',
          grant_types: ['authorization_code', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        })
      ),
      env,
      ctx
    );
    const b = await clientB.json<any>();
    await redeem(
      `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:token-exchange')}` +
        `&subject_token=${tokens.access_token}` +
        `&subject_token_type=${encodeURIComponent('urn:ietf:params:oauth:token-type:access_token')}` +
        `&client_id=${b.client_id}&client_secret=${b.client_secret}`
    );
    expect(last()).toEqual({ category: 'token-exchange-grant', reason: 'cross_client_subject_token' });

    // Replaying the consumed code is tagged, answered generically, and revokes the grant
    // (OAuth 2.1 code-replay defense) — so this row runs after the refresh rows above.
    const replay = await redeem(
      `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${credentials}`
    );
    expect(last()).toEqual({ category: 'authorization-code-grant', reason: 'code_replayed' });
    const replayBody = await replay.json<any>();
    expect(replayBody).toEqual({ error: 'invalid_grant', error_description: 'Authorization code already used' });

    // EMA is not configured, so jwt-bearer is not a supported grant; the wire says only that.
    const ema = await redeem(
      `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer')}&${credentials}`
    );
    expect(last()).toEqual({ category: 'token-endpoint-request', reason: 'grant_type_not_supported' });
    expect(await ema.json<any>()).toMatchObject({ error: 'unsupported_grant_type' });
  });

  it('never hands an expired or unknown token in our own format to resolveExternalToken', async () => {
    const resolver = vi.fn(async ({ token }: { token: string }) =>
      token === 'external-api-token' ? { props: { userId: 'external' }, audience: TEST_RESOURCE } : null
    );
    const provider = createProvider({ resolveExternalToken: resolver, accessTokenTTL: 3600 });
    const api = (token: string) =>
      provider.fetch(
        createMockRequest('https://example.com/api/x', 'GET', { Authorization: `Bearer ${token}` }),
        env,
        ctx
      );

    // A real access token, aged out of storage: what every MCP client sends before it refreshes.
    const { code, credentials } = await authorizationCode(provider);
    const tokens = await (
      await provider.fetch(
        form(`grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${credentials}`),
        env,
        ctx
      )
    ).json<any>();
    env.OAUTH_KV.advanceTime(3601 * 1000);
    const expired = await api(tokens.access_token);
    expect(expired.status).toBe(401);
    expect(last()).toEqual({ category: 'protected-resource', reason: 'token_not_found' });

    // A forgery of our format is ours too: never forwarded as an external credential, including
    // for a user ID that itself contains colons.
    expect((await api(`someone:${'a'.repeat(16)}:${'b'.repeat(32)}`)).status).toBe(401);
    expect((await api(`tenant:acme:user-7:${'a'.repeat(16)}:${'b'.repeat(32)}`)).status).toBe(401);
    expect(resolver).not.toHaveBeenCalled();

    // A genuinely external credential still reaches the resolver.
    expect((await api('external-api-token')).status).toBe(200);
    expect(resolver).toHaveBeenCalledTimes(1);
  });

  it('passes the Worker env to tokenExchangeCallback, on code exchange, refresh and token exchange', async () => {
    const seen: Array<{ grantType: string; env: unknown }> = [];
    const provider = createProvider({
      tokenExchangeCallback: ({ grantType, env: callbackEnv }: { grantType: string; env: unknown }) => {
        seen.push({ grantType, env: callbackEnv });
      },
    });
    const { code, credentials } = await authorizationCode(provider);
    const tokens = await (
      await provider.fetch(
        form(`grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${credentials}`),
        env,
        ctx
      )
    ).json<any>();
    await provider.fetch(
      form(`grant_type=refresh_token&refresh_token=${tokens.refresh_token}&${credentials}`),
      env,
      ctx
    );
    const exchanged = await provider.fetch(
      form(
        `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:token-exchange')}` +
          `&subject_token=${tokens.access_token}` +
          `&subject_token_type=${encodeURIComponent('urn:ietf:params:oauth:token-type:access_token')}&${credentials}`
      ),
      env,
      ctx
    );
    expect(exchanged.status).toBe(200);

    // The same env the Worker's fetch received, on every grant: no per-request provider needed.
    expect(seen.map(({ grantType }) => grantType)).toEqual([
      'authorization_code',
      'refresh_token',
      'urn:ietf:params:oauth:grant-type:token-exchange',
    ]);
    for (const call of seen) expect(call.env).toBe(env);
  });

  it('revokes the grant when tokenExchangeCallback throws invalid_grant, which can never recover', async () => {
    // A proxy server's upstream refresh token is dead for good: the grant goes too, so the client
    // re-authorizes instead of refreshing a grant that can never work again.
    let failure: OAuthError | undefined;
    const provider = createProvider({
      tokenExchangeCallback: ({ grantType }: { grantType: string }) => {
        if (grantType === 'refresh_token' && failure) throw failure;
      },
    });
    const refresh = (refreshToken: string, credentials: string) =>
      provider.fetch(form(`grant_type=refresh_token&refresh_token=${refreshToken}&${credentials}`), env, ctx);
    const grantKeys = async () => (await env.OAUTH_KV.list({ prefix: 'grant:' })).keys.length;
    const issue = async () => {
      const { code, credentials } = await authorizationCode(provider);
      const tokens = await (
        await provider.fetch(
          form(
            `grant_type=authorization_code&code=${code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${credentials}`
          ),
          env,
          ctx
        )
      ).json<any>();
      return { refreshToken: tokens.refresh_token as string, accessToken: tokens.access_token as string, credentials };
    };

    // A transient upstream failure answers and the grant survives, ready for the retry.
    failure = new OAuthError('temporarily_unavailable', { description: 'Upstream is down', statusCode: 503 });
    const kept = await issue();
    expect((await refresh(kept.refreshToken, kept.credentials)).status).toBe(503);
    expect(await grantKeys()).toBe(1);

    // invalid_grant: the same answer to the client, and the grant and its access token are gone.
    failure = new OAuthError('invalid_grant', { description: 'Upstream grant revoked' });
    const revoked = await issue();
    expect(await grantKeys()).toBe(2);
    const denied = await refresh(revoked.refreshToken, revoked.credentials);
    expect(await denied.json<any>()).toEqual({ error: 'invalid_grant', error_description: 'Upstream grant revoked' });
    expect(await grantKeys()).toBe(1);
    const api = await provider.fetch(
      createMockRequest('https://example.com/api/x', 'GET', { Authorization: `Bearer ${revoked.accessToken}` }),
      env,
      ctx
    );
    expect(api.status).toBe(401);

    // A retry now fails in the library, before the callback runs.
    await refresh(revoked.refreshToken, revoked.credentials);
    expect(last()).toEqual({ category: 'refresh-token-grant', reason: 'grant_not_found' });
  });

  it('wraps a callback OAuthError as callback_error and passes a callback-supplied internal through', async () => {
    const throwing = createProvider({
      tokenExchangeCallback: () => {
        throw new OAuthError('invalid_grant', { description: 'upstream says no' });
      },
    });
    const first = await authorizationCode(throwing);
    const denied = await throwing.fetch(
      form(
        `grant_type=authorization_code&code=${first.code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${first.credentials}`
      ),
      env,
      ctx
    );
    expect(await denied.json<any>()).toEqual({ error: 'invalid_grant', error_description: 'upstream says no' });
    expect(last()).toMatchObject({ category: 'token-exchange-callback', reason: 'callback_error' });
    expect(last().detail).toBeInstanceOf(OAuthError);

    const tagged = createProvider({
      tokenExchangeCallback: () => {
        throw new OAuthError('invalid_grant', {
          description: 'upstream says no',
          internal: { category: 'upstream-idp', reason: 'refresh_rejected' },
        });
      },
    });
    const second = await authorizationCode(tagged);
    await tagged.fetch(
      form(
        `grant_type=authorization_code&code=${second.code}&redirect_uri=${encodeURIComponent(REDIRECT)}&${second.credentials}`
      ),
      env,
      ctx
    );
    expect(last()).toEqual({ category: 'upstream-idp', reason: 'refresh_rejected' });
  });
});

describe('redirect URI policy: https, or http on a loopback host', () => {
  let env: ReturnType<typeof createMockEnv>;
  let ctx: MockExecutionContext;
  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
  });
  afterEach(() => env.OAUTH_KV.clear());

  function createProvider(overrides: Record<string, unknown> = {}) {
    return new OAuthProvider({
      apiRoute: ['/api/'],
      apiHandler: TestApiHandler,
      defaultHandler: testDefaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      ...overrides,
    });
  }
  const register = (provider: ReturnType<typeof createProvider>, redirectUri: string) =>
    provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ redirect_uris: [redirectUri], client_name: 'c', token_endpoint_auth_method: 'none' })
      ),
      env,
      ctx
    );
  const helpers = async (provider: ReturnType<typeof createProvider>) => {
    await provider.fetch(createMockRequest('https://example.com/'), env, ctx);
    return env.OAUTH_PROVIDER!;
  };

  it.each([
    ['remote http', 'http://client.example.com/callback'],
    ['a private-use scheme', 'myapp://callback'],
    ['a reverse-domain private-use scheme', 'com.example.app:/oauth/callback'],
    ['userinfo', 'https://user@client.example.com/callback'],
    ['a fragment', 'https://client.example.com/callback#frag'],
    ['an empty fragment', 'https://client.example.com/callback#'],
  ])('refuses %s at registration, createClient and updateClient', async (_label, redirectUri) => {
    const provider = createProvider();
    const response = await register(provider, redirectUri);
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_client_metadata' });

    const oauth = await helpers(provider);
    await expect(
      oauth.createClient({ redirectUris: [redirectUri], tokenEndpointAuthMethod: 'none' })
    ).rejects.toThrow();
    const client = await oauth.createClient({
      redirectUris: ['https://client.example.com/callback'],
      tokenEndpointAuthMethod: 'none',
    });
    // updateClient validated nothing before this policy.
    await expect(oauth.updateClient(client.clientId, { redirectUris: [redirectUri] })).rejects.toThrow();
    expect((await oauth.lookupClient(client.clientId))!.redirectUris).toEqual(['https://client.example.com/callback']);
  });

  it('holds clients registered before the policy to it at authorization', async () => {
    const provider = createProvider();
    // A 0.x-era client record with a remote http redirect, written straight to storage.
    await env.OAUTH_KV.put(
      'client:legacy',
      JSON.stringify({
        clientId: 'legacy',
        redirectUris: ['http://client.example.com/callback'],
        tokenEndpointAuthMethod: 'none',
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
      })
    );
    const oauth = await helpers(provider);
    const error = await oauth
      .parseAuthRequest(
        new Request(
          'https://example.com/authorize?response_type=code&client_id=legacy' +
            `&redirect_uri=${encodeURIComponent('http://client.example.com/callback')}` +
            '&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'
        )
      )
      .catch((thrown: unknown) => thrown);
    // Rendered locally: never redirect to a URI the policy rejects.
    expect(error).toMatchObject({ name: 'AuthorizationError', code: 'invalid_request', redirectUri: undefined });
  });

  it('accepts a registration that also lists callbacks the policy refuses, and holds each request to it', async () => {
    // What some Cursor versions register: a private-use callback next to https and loopback ones.
    const cursorRedirectUris = [
      'cursor://anysphere.cursor-mcp/oauth/callback',
      'https://www.cursor.com/agents/mcp/oauth/callback',
      'http://localhost:8787/callback',
    ];
    const provider = createProvider();
    const response = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ redirect_uris: cursorRedirectUris, client_name: 'Cursor', token_endpoint_auth_method: 'none' })
      ),
      env,
      ctx
    );
    expect(response.status).toBe(201);
    const { client_id: clientId } = (await response.json()) as { client_id: string };

    const oauth = await helpers(provider);
    const created = await oauth.createClient({ redirectUris: cursorRedirectUris, tokenEndpointAuthMethod: 'none' });
    await expect(oauth.updateClient(created.clientId, { redirectUris: cursorRedirectUris })).resolves.toBeTruthy();

    const authorizeUrl = (redirectUri: string) =>
      new Request(
        `https://example.com/authorize?response_type=code&client_id=${clientId}` +
          `&redirect_uri=${encodeURIComponent(redirectUri)}` +
          '&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'
      );
    // The callback Cursor signs in with is accepted.
    const request = await oauth.parseAuthRequest(authorizeUrl('http://localhost:8787/callback'));
    expect(request.redirectUri).toBe('http://localhost:8787/callback');
    // The private-use one is refused locally, never redirected to.
    const refused = await oauth
      .parseAuthRequest(authorizeUrl('cursor://anysphere.cursor-mcp/oauth/callback'))
      .catch((thrown: unknown) => thrown);
    expect(refused).toMatchObject({ name: 'AuthorizationError', code: 'invalid_request', redirectUri: undefined });
    // Nor can a caller-built request send a code there.
    await expect(
      oauth.completeAuthorization({
        request: { ...request, redirectUri: 'cursor://anysphere.cursor-mcp/oauth/callback' },
        userId: 'user-1',
        metadata: {},
        scope: [],
        props: {},
      })
    ).rejects.toThrow();
    expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
  });

  it.each([
    ['a dangerous scheme', 'javascript:alert(1)'],
    ['a fragment', 'https://client.example.com/other#frag'],
    ['userinfo', 'https://user@client.example.com/other'],
  ])('refuses a registration listing %s, even next to a usable callback', async (_label, redirectUri) => {
    const provider = createProvider();
    const response = await provider.fetch(
      createMockRequest(
        'https://example.com/oauth/register',
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback', redirectUri],
          client_name: 'c',
          token_endpoint_auth_method: 'none',
        })
      ),
      env,
      ctx
    );
    expect(response.status).toBe(400);
    const oauth = await helpers(provider);
    await expect(
      oauth.createClient({
        redirectUris: ['https://client.example.com/callback', redirectUri],
        tokenEndpointAuthMethod: 'none',
      })
    ).rejects.toThrow();
  });

  it('accepts private-use schemes for native apps only with allowPrivateUseRedirectUris, never remote http', async () => {
    const provider = createProvider({ allowPrivateUseRedirectUris: true });
    for (const redirectUri of ['myapp://callback', 'com.example.app:/oauth/callback']) {
      expect((await register(provider, redirectUri)).status).toBe(201);
    }
    expect((await register(provider, 'http://client.example.com/callback')).status).toBe(400);
    expect((await register(provider, 'javascript:alert(1)')).status).toBe(400);
  });
});

describe('user IDs cannot contain ":"', () => {
  let env: ReturnType<typeof createMockEnv>;
  let ctx: MockExecutionContext;
  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
  });
  afterEach(() => env.OAUTH_KV.clear());

  async function helpers() {
    const provider = new OAuthProvider({
      apiRoute: ['/api/'],
      apiHandler: TestApiHandler,
      defaultHandler: testDefaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
    });
    await provider.fetch(createMockRequest('https://example.com/'), env, ctx);
    return env.OAUTH_PROVIDER!;
  }

  it('refuses to issue for one: its tokens could never be validated', async () => {
    const oauth = await helpers();
    const client = await oauth.createClient({
      redirectUris: ['https://client.example/cb'],
      tokenEndpointAuthMethod: 'none',
    });
    const request = await oauth.parseAuthRequest(
      new Request(
        `https://example.com/authorize?response_type=code&client_id=${client.clientId}` +
          `&redirect_uri=${encodeURIComponent('https://client.example/cb')}` +
          '&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'
      )
    );
    await expect(
      oauth.completeAuthorization({ request, userId: 'tenant:user-7', metadata: {}, scope: [], props: {} })
    ).rejects.toThrow('userId must be a non-empty string without ":"');
    expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
  });

  it("keeps another user's legacy grant out of user a's list and revocation", async () => {
    const oauth = await helpers();
    const client = await oauth.createClient({
      redirectUris: ['https://client.example/cb'],
      tokenEndpointAuthMethod: 'none',
    });
    // A grant stored before this rule, for user `a:!`, whose key starts with `grant:a:` and, since `!`
    // sorts before every grant ID character, is listed ahead of a's own grants.
    await env.OAUTH_KV.put(
      'grant:a:!:legacygrant00001',
      JSON.stringify({
        id: 'legacygrant00001',
        clientId: client.clientId,
        userId: 'a:!',
        scope: [],
        metadata: { label: 'someone else' },
        createdAt: 1,
      }),
      { metadata: { clientId: client.clientId, resource: TEST_RESOURCE, redirectUri: 'https://client.example/cb' } }
    );
    expect((await oauth.listUserGrants('a')).items).toEqual([]);

    // Completing an authorization for `a` revokes a's earlier grants for the client, not a:!'s.
    const request = await oauth.parseAuthRequest(
      new Request(
        `https://example.com/authorize?response_type=code&client_id=${client.clientId}` +
          `&redirect_uri=${encodeURIComponent('https://client.example/cb')}` +
          '&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256'
      )
    );
    await oauth.completeAuthorization({ request, userId: 'a', metadata: {}, scope: [], props: {} });
    expect(await env.OAUTH_KV.get('grant:a:!:legacygrant00001')).not.toBeNull();
    expect((await oauth.listUserGrants('a')).items).toHaveLength(1);

    // A page the legacy key fills entirely doesn't end the listing early: a's grant still comes back.
    const firstPage = await oauth.listUserGrants('a', { limit: 1 });
    expect(firstPage.items.map((grant) => grant.userId)).toEqual(['a']);
  });
});

describe('Enterprise-Managed Authorization on an authorization server with several resources', () => {
  const issuer = 'https://auth.example.com';
  const idp = 'https://idp.example.com';
  const calendarResource = 'https://calendar.example.com/mcp';
  const driveResource = 'https://drive.example.com/mcp';
  let env: TestEnv;
  let ctx: MockExecutionContext;
  let privateKey: CryptoKey;
  let authorizationServer: OAuthAuthorizationServer<TestEnv>;
  let client: { client_id: string; client_secret: string };

  beforeEach(async () => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
    const key = await createRsaJwtKey();
    privateKey = key.privateKey;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) =>
      input === `${idp}/jwks.json` ? Response.json({ keys: [key.publicJwk] }) : new Response('', { status: 404 })
    );
    // No defaultResource: a request without `resource` has to be routed by the assertion.
    authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource, driveResource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read', 'drive:read'],
      enterpriseManagedAuthorization: {
        trustedIssuers: async ({ iss }) => (iss === idp ? { issuer: idp, jwksUri: `${idp}/jwks.json` } : null),
        mapClaims: async ({ claims, requestedScope }) => ({
          userId: `enterprise-${claims.sub}`,
          scope: requestedScope,
          props: { subject: claims.sub },
        }),
      },
    });
    const response = await authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          token_endpoint_auth_method: 'client_secret_post',
        })
      ),
      env,
      ctx
    );
    client = await response.json();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function assertion(claims: Record<string, unknown>) {
    const now = Math.floor(Date.now() / 1000);
    return signJwt(privateKey, {
      iss: idp,
      sub: 'employee-123',
      aud: issuer,
      client_id: client.client_id,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + 300,
      ...claims,
    });
  }

  function redeem(idJag: string, resource?: string) {
    const params = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: idJag,
      client_id: client.client_id,
      client_secret: client.client_secret,
    });
    if (resource) params.set('resource', resource);
    return authorizationServer.fetch(
      createMockRequest(
        `${issuer}/oauth/token`,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        params.toString()
      ),
      env,
      ctx
    );
  }

  it("should bind the token to the ID-JAG's resource when the request omits resource", async () => {
    const response = await redeem(await assertion({ resource: driveResource, scope: 'drive:read' }));

    expect(response.status).toBe(200);
    const tokens = await response.json<{ access_token: string; resource: string; scope: string }>();
    expect(tokens).toMatchObject({ resource: driveResource, scope: 'drive:read' });
    await expect(authorizationServer.validateToken(driveResource, tokens.access_token, env)).resolves.toMatchObject({
      audience: driveResource,
    });
    await expect(authorizationServer.validateToken(calendarResource, tokens.access_token, env)).resolves.toBeNull();
  });

  it('should still require resource when neither the request nor the ID-JAG names one', async () => {
    const response = await redeem(await assertion({}));

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_target' });
  });

  it('should reject a request resource that differs from the signed resource claim', async () => {
    const response = await redeem(await assertion({ resource: driveResource }), calendarResource);

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_target' });
    expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
  });

  it('should reject an ID-JAG resource that names no configured resource', async () => {
    const response = await redeem(await assertion({ resource: 'https://other.example.com/mcp' }));

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_target' });
    expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
  });

  it('should not reveal which resources are configured to an assertion whose signature fails', async () => {
    const forger = await createRsaJwtKey();
    const forge = (resource: string) =>
      signJwt(forger.privateKey, {
        iss: idp,
        sub: 'employee-123',
        aud: issuer,
        client_id: client.client_id,
        jti: crypto.randomUUID(),
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
        resource,
      });

    const known = await redeem(await forge(driveResource));
    const unknown = await redeem(await forge('https://other.example.com/mcp'));
    const unnamed = await redeem(await forge(''));

    for (const response of [known, unknown, unnamed]) {
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'Invalid assertion',
      });
    }
  });

  it('should bind the token to the configured entry of an array resource claim', async () => {
    const response = await redeem(
      await assertion({ resource: ['https://other.example.com/mcp', driveResource], scope: 'drive:read' })
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ resource: driveResource });
  });

  it('should not count a query variant of a listed resource as a second resource', async () => {
    const response = await redeem(
      await assertion({ resource: [driveResource, `${calendarResource}?mode=x`], scope: 'drive:read' })
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ resource: driveResource });
  });

  it('should require resource when an array resource claim names several configured resources', async () => {
    const jwt = await assertion({ resource: [calendarResource, driveResource], scope: 'calendar:read' });

    const unrouted = await redeem(jwt);
    expect(unrouted.status).toBe(400);
    await expect(unrouted.json()).resolves.toMatchObject({ error: 'invalid_target' });

    // The ambiguity error happens before the replay marker, so the same assertion can be retried.
    const routed = await redeem(jwt, calendarResource);
    expect(routed.status).toBe(200);
    await expect(routed.json()).resolves.toMatchObject({ resource: calendarResource });
  });

  it('should require resource for several configured resources even when one is the default', async () => {
    authorizationServer = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [calendarResource, driveResource],
      defaultResource: calendarResource,
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['calendar:read', 'drive:read'],
      enterpriseManagedAuthorization: {
        trustedIssuers: async ({ iss }) => (iss === idp ? { issuer: idp, jwksUri: `${idp}/jwks.json` } : null),
        mapClaims: async ({ claims, requestedScope }) => ({
          userId: `enterprise-${claims.sub}`,
          scope: requestedScope,
          props: { subject: claims.sub },
        }),
      },
    });
    const jwt = await assertion({ resource: [calendarResource, driveResource], scope: 'calendar:read' });

    const unrouted = await redeem(jwt);
    expect(unrouted.status).toBe(400);
    await expect(unrouted.json()).resolves.toMatchObject({ error: 'invalid_target' });

    const routed = await redeem(jwt, driveResource);
    expect(routed.status).toBe(200);
    await expect(routed.json()).resolves.toMatchObject({ resource: driveResource });

    const single = await redeem(await assertion({ resource: driveResource, scope: 'drive:read' }));
    await expect(single.json()).resolves.toMatchObject({ resource: driveResource });
  });

  it('should reject an expired multi-resource assertion as invalid_grant rather than invalid_target', async () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = await assertion({
      resource: [calendarResource, driveResource],
      scope: 'calendar:read',
      iat: now - 400,
      exp: now - 120,
    });

    const response = await redeem(expired);
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({
      error: 'invalid_grant',
      error_description: 'Invalid assertion',
    });
  });
});

type IdJagTestAlg = 'RS256' | 'RS384' | 'RS512' | 'PS256' | 'ES256' | 'ES384' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

const ID_JAG_TEST_ALGORITHMS: Record<
  IdJagTestAlg,
  {
    generate: Exclude<Parameters<SubtleCrypto['generateKey']>[0], string>;
    sign: Exclude<Parameters<SubtleCrypto['sign']>[0], string>;
  }
> = {
  RS256: {
    generate: {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
    },
    sign: { name: 'RSASSA-PKCS1-v1_5' },
  },
  RS384: {
    generate: {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-384',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
    },
    sign: { name: 'RSASSA-PKCS1-v1_5' },
  },
  RS512: {
    generate: {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-512',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
    },
    sign: { name: 'RSASSA-PKCS1-v1_5' },
  },
  PS256: {
    generate: { name: 'RSA-PSS', hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    sign: { name: 'RSA-PSS', saltLength: 32 },
  },
  ES256: { generate: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' } },
  ES384: { generate: { name: 'ECDSA', namedCurve: 'P-384' }, sign: { name: 'ECDSA', hash: 'SHA-384' } },
  'ML-DSA-44': { generate: { name: 'ML-DSA-44' }, sign: { name: 'ML-DSA-44' } },
  'ML-DSA-65': { generate: { name: 'ML-DSA-65' }, sign: { name: 'ML-DSA-65' } },
  'ML-DSA-87': { generate: { name: 'ML-DSA-87' }, sign: { name: 'ML-DSA-87' } },
};

/** A signing key for any EMA algorithm, with the public JWK an IdP would publish for it. */
async function createIdJagKey(alg: IdJagTestAlg, kid: string) {
  const keyPair = (await crypto.subtle.generateKey(ID_JAG_TEST_ALGORITHMS[alg].generate, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const exported = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as unknown as Record<string, unknown>;
  // An RFC 9964 public key is only kty, alg and pub; drop the null members Node's export adds.
  const publicJwk = alg.startsWith('ML-DSA')
    ? { kty: 'AKP', alg, pub: exported.pub, kid, use: 'sig' }
    : { ...exported, kid, alg, use: 'sig' };
  return {
    publicJwk,
    sign: async (claims: Record<string, unknown>, header: Record<string, unknown> = {}) => {
      const signingInput = `${jsonToBase64Url({ alg, typ: 'oauth-id-jag+jwt', kid, ...header })}.${jsonToBase64Url(claims)}`;
      const signature = await crypto.subtle.sign(
        ID_JAG_TEST_ALGORITHMS[alg].sign,
        keyPair.privateKey,
        new TextEncoder().encode(signingInput)
      );
      return `${signingInput}.${bytesToBase64Url(new Uint8Array(signature))}`;
    },
  };
}

describe('Enterprise-Managed Authorization hardening', () => {
  const issuer = 'https://auth.example.com';
  const idp = 'https://idp.example.com';
  const resource = 'https://mcp.example.com/mcp';
  let env: TestEnv;
  let ctx: MockExecutionContext;
  let jwks: { keys: unknown[] };
  let jwksFetches: number;
  let reasons: string[];

  beforeEach(() => {
    env = createMockEnv();
    ctx = new MockExecutionContext();
    jwks = { keys: [] };
    jwksFetches = 0;
    reasons = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (input !== `${idp}/jwks.json`) return new Response('', { status: 404 });
      jwksFetches++;
      return Response.json(jwks);
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  async function setup(options: { algorithms?: string[]; trustedIssuer?: string } & Partial<EmaOptions<TestEnv>> = {}) {
    const { algorithms = ['RS256'], trustedIssuer = idp, ...ema } = options;
    const server = new OAuthAuthorizationServer<TestEnv>({
      issuer,
      resources: [resource],
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['read'],
      onError: ({ internal }) => {
        reasons.push(internal.reason);
      },
      enterpriseManagedAuthorization: {
        trustedIssuers: async ({ iss }) =>
          iss === trustedIssuer ? { issuer: trustedIssuer, jwksUri: `${idp}/jwks.json`, algorithms } : null,
        mapClaims: async ({ claims, requestedScope }) => ({
          userId: `enterprise-${claims.sub}`,
          scope: requestedScope,
          props: {},
        }),
        ...ema,
      },
    });
    const response = await server.fetch(
      createMockRequest(
        `${issuer}/oauth/register`,
        'POST',
        { 'Content-Type': 'application/json' },
        JSON.stringify({
          redirect_uris: ['https://client.example.com/callback'],
          token_endpoint_auth_method: 'client_secret_post',
        })
      ),
      env,
      ctx
    );
    const client = await response.json<{ client_id: string; client_secret: string }>();
    const claims = (overrides: Record<string, unknown> = {}) => {
      const now = Math.floor(Date.now() / 1000);
      return {
        iss: idp,
        sub: 'employee-123',
        aud: issuer,
        client_id: client.client_id,
        jti: crypto.randomUUID(),
        iat: now,
        exp: now + 300,
        scope: 'read',
        ...overrides,
      };
    };
    const redeem = (assertion: string) =>
      server.fetch(
        createMockRequest(
          `${issuer}/oauth/token`,
          'POST',
          { 'Content-Type': 'application/x-www-form-urlencoded' },
          new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            assertion,
            client_id: client.client_id,
            client_secret: client.client_secret,
          }).toString()
        ),
        env,
        ctx
      );
    return { server, client, claims, redeem };
  }

  describe('signing algorithms', () => {
    it.each(['RS384', 'RS512', 'PS256', 'ES384'] as const)('should redeem an ID-JAG signed with %s', async (alg) => {
      const key = await createIdJagKey(alg, `${alg}-key`);
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({ algorithms: [alg] });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ resource, scope: 'read' });
    });

    it('should keep RS256 as the only default algorithm', async () => {
      const key = await createIdJagKey('PS256', 'ps');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({ algorithms: undefined });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['invalid_alg']);
    });

    it('should not verify an ES256 assertion with a P-384 key published under the same kid', async () => {
      const p384 = await createIdJagKey('ES384', 'shared');
      const p256 = await createIdJagKey('ES256', 'shared');
      jwks.keys = [{ ...p384.publicJwk, alg: undefined }];
      const { claims, redeem } = await setup({ algorithms: ['ES256'] });

      const response = await redeem(await p256.sign(claims()));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['no_matching_key']);
    });

    it('should accept the application/oauth-id-jag+jwt typ in any case', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup();

      const response = await redeem(await key.sign(claims(), { typ: 'Application/OAuth-ID-JAG+JWT' }));

      expect(response.status).toBe(200);
    });

    it('should reject a crit header before fetching any key', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup();

      const response = await redeem(await key.sign(claims(), { crit: ['exp'] }));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['assertion_malformed']);
      expect(jwksFetches).toBe(0);
    });

    it('should accept a JWKS over the client-assertion 64 KB cap, up to 128 KB', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      const filler = Array.from({ length: 170 }, (_, i) => ({ ...key.publicJwk, kid: `old-${i}` }));
      jwks.keys = [...filler, key.publicJwk];
      expect(JSON.stringify(jwks).length).toBeGreaterThan(64 * 1024);
      expect(JSON.stringify(jwks).length).toBeLessThan(128 * 1024);
      const { claims, redeem } = await setup();

      await expect(redeem(await key.sign(claims()))).resolves.toHaveProperty('status', 200);

      jwks.keys = [...filler, ...filler, key.publicJwk];
      const oversized = await setup();
      const response = await oversized.redeem(await key.sign(oversized.claims()));
      expect(response.status).toBe(400);
      expect(reasons).toEqual(['jwks_fetch_failed']);
    });
  });

  describe.runIf(isJwtAlgorithmAvailable('ML-DSA-44'))('ML-DSA (RFC 9964)', () => {
    it.each(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const)(
      'should redeem an ID-JAG signed with %s against an AKP key',
      async (alg) => {
        const key = await createIdJagKey(alg, 'pq-key');
        const classical = await createIdJagKey('ES256', 'classical-key');
        jwks.keys = [classical.publicJwk, key.publicJwk];
        const { claims, redeem } = await setup({ algorithms: ['ES256', alg] });

        const assertion = await key.sign(claims());
        expect(assertion.length).toBeLessThan(16 * 1024);
        const response = await redeem(assertion);

        expect(response.status).toBe(200);
        await expect(response.json()).resolves.toMatchObject({ resource, scope: 'read' });
      }
    );

    it('should require an issuer to opt in to ML-DSA', async () => {
      const key = await createIdJagKey('ML-DSA-65', 'pq-key');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({ algorithms: ['RS256', 'ES256'] });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['invalid_alg']);
    });

    it('should ignore a published AKP key that carries its private seed', async () => {
      const key = await createIdJagKey('ML-DSA-44', 'pq-key');
      jwks.keys = [{ ...key.publicJwk, priv: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }];
      const { claims, redeem } = await setup({ algorithms: ['ML-DSA-44'] });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['no_matching_key']);
    });
  });

  it('should report alg_unavailable, without fetching keys, when the runtime lacks ML-DSA', async () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, 'SubtleCrypto');
    // A Worker without the webcrypto_modern_algorithms flag has no SubtleCrypto.supports.
    Object.defineProperty(globalThis, 'SubtleCrypto', { value: {}, configurable: true, writable: true });
    try {
      const { claims, redeem } = await setup({ algorithms: ['ML-DSA-65'] });
      const header = jsonToBase64Url({ alg: 'ML-DSA-65', typ: 'oauth-id-jag+jwt', kid: 'pq' });
      const response = await redeem(`${header}.${jsonToBase64Url(claims())}.${bytesToBase64Url(new Uint8Array(8))}`);

      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({
        error: 'invalid_grant',
        error_description: 'Invalid assertion',
      });
      expect(reasons).toEqual(['alg_unavailable']);
      expect(jwksFetches).toBe(0);
    } finally {
      if (original) Object.defineProperty(globalThis, 'SubtleCrypto', original);
    }
  });

  describe('key rotation', () => {
    it('should refetch the JWKS when a cached key under the same kid no longer verifies', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date('2026-12-03T12:00:00Z'));
      const before = await createIdJagKey('RS256', 'k1');
      const after = await createIdJagKey('RS256', 'k1');
      jwks.keys = [before.publicJwk];
      const { claims, redeem } = await setup();

      await expect(redeem(await before.sign(claims()))).resolves.toHaveProperty('status', 200);
      expect(jwksFetches).toBe(1);

      // The IdP rotates and reuses the kid. Inside the refresh cool-down the cached set is kept.
      jwks.keys = [after.publicJwk];
      await expect(redeem(await after.sign(claims()))).resolves.toHaveProperty('status', 400);
      expect(jwksFetches).toBe(1);

      vi.setSystemTime(new Date('2026-12-03T12:00:31Z'));
      await expect(redeem(await after.sign(claims()))).resolves.toHaveProperty('status', 200);
      expect(jwksFetches).toBe(2);

      // A burst of bad signatures right after costs the IdP no further fetches.
      const forger = await createIdJagKey('RS256', 'k1');
      for (let i = 0; i < 3; i++) {
        await expect(redeem(await forger.sign(claims()))).resolves.toHaveProperty('status', 400);
      }
      expect(jwksFetches).toBe(2);
      expect(reasons).toEqual(['signature_failed', 'signature_failed', 'signature_failed', 'signature_failed']);
    });
  });

  describe('replay protection', () => {
    it('should keep the replay marker for the clock skew past exp', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({ clockSkewSeconds: 120 });
      const put = vi.spyOn(env.OAUTH_KV, 'put');
      const now = Math.floor(Date.now() / 1000);

      await expect(redeem(await key.sign(claims({ iat: now, exp: now + 300 })))).resolves.toHaveProperty('status', 200);

      const marker = put.mock.calls.find(([name]) => String(name).startsWith('enterprise-jti:'));
      const ttl = (marker?.[2] as { expirationTtl: number }).expirationTtl;
      expect(ttl).toBeGreaterThanOrEqual(418);
      expect(ttl).toBeLessThanOrEqual(420);
    });

    it('should issue a token for an assertion past exp but within the clock skew', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup();
      const now = Math.floor(Date.now() / 1000);

      const response = await redeem(await key.sign(claims({ iat: now - 200, exp: now - 10 })));

      expect(response.status).toBe(200);
      expect(reasons).toEqual([]);
    });

    it('should record redemptions in a configured replayStore instead of KV', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const seen = new Set<string>();
      const marks: Parameters<EmaReplayStore<TestEnv>['markUsed']>[0][] = [];
      const { claims, redeem } = await setup({
        replayStore: {
          async markUsed(input) {
            marks.push(input);
            const id = `${input.issuer}\n${input.jti}`;
            if (seen.has(id)) return false;
            seen.add(id);
            return true;
          },
        },
      });
      const idJagClaims = claims();
      const assertion = await key.sign(idJagClaims);

      await expect(redeem(assertion)).resolves.toHaveProperty('status', 200);
      const replay = await redeem(assertion);

      expect(replay.status).toBe(400);
      await expect(replay.json()).resolves.toMatchObject({ error: 'invalid_grant' });
      expect(reasons).toEqual(['replayed']);
      expect(marks).toHaveLength(2);
      expect(marks[0]).toEqual({ issuer: idp, jti: idJagClaims.jti, expiresAt: idJagClaims.exp + 60, env });
      expect((await env.OAUTH_KV.list({ prefix: 'enterprise-jti:' })).keys).toHaveLength(0);
    });

    it('should treat a replayStore answer other than true as a replay', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({
        replayStore: { markUsed: async () => undefined as unknown as boolean },
      });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(400);
      expect(reasons).toEqual(['replayed']);
      expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('should propagate a replayStore error, so an unavailable store fails closed', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({
        replayStore: {
          markUsed: async () => {
            throw new Error('replay store unavailable');
          },
        },
      });

      await expect(redeem(await key.sign(claims()))).rejects.toThrow('replay store unavailable');
      expect((await env.OAUTH_KV.list({ prefix: 'grant:' })).keys).toHaveLength(0);
    });

    it('should reject a replayStore without markUsed at construction time', () => {
      expect(
        () =>
          new OAuthAuthorizationServer<TestEnv>({
            issuer,
            resources: [resource],
            enterpriseManagedAuthorization: {
              trustedIssuers: async () => null,
              mapClaims: async () => null,
              replayStore: {} as EmaReplayStore<TestEnv>,
            },
          })
      ).toThrow('enterpriseManagedAuthorization.replayStore must be an object with a markUsed function');
    });
  });

  describe('onTokenIssued and expires_in', () => {
    it('should leave the time onTokenIssued took out of expires_in', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date('2026-12-03T12:00:00Z'));
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem, server } = await setup({
        onTokenIssued: async ({ expiresIn }) => {
          expect(expiresIn).toBe(3600);
          // A slow audit write.
          vi.setSystemTime(new Date('2026-12-03T12:00:07Z'));
        },
      });

      const response = await redeem(await key.sign(claims()));

      expect(response.status).toBe(200);
      const tokens = await response.json<{ access_token: string; expires_in: number }>();
      expect(tokens.expires_in).toBe(3593);
      await expect(server.validateToken(resource, tokens.access_token, env)).resolves.not.toBeNull();
    });

    it('should keep the full lifetime when no onTokenIssued is set', async () => {
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup();

      const response = await redeem(await key.sign(claims()));

      await expect(response.json()).resolves.toMatchObject({ expires_in: 3600 });
    });

    it('should fail rather than return a token onTokenIssued outlasted', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date('2026-12-03T12:00:00Z'));
      const key = await createIdJagKey('RS256', 'rs');
      jwks.keys = [key.publicJwk];
      const { claims, redeem } = await setup({
        onTokenIssued: async () => {
          vi.setSystemTime(new Date('2026-12-03T13:00:00Z'));
        },
      });

      await expect(redeem(await key.sign(claims()))).rejects.toThrow('outlasted the access token');
    });
  });

  it('should reject an ID-JAG this server issued itself (ID-JAG §9.3)', async () => {
    const key = await createIdJagKey('RS256', 'rs');
    jwks.keys = [key.publicJwk];
    const { claims, redeem } = await setup({ trustedIssuer: issuer });

    const response = await redeem(await key.sign(claims({ iss: issuer })));

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    expect(reasons).toEqual(['self_issued']);
  });

  it('should pass typed identity claims to mapClaims, and drop malformed ones with a warning', async () => {
    const key = await createIdJagKey('RS256', 'rs');
    jwks.keys = [key.publicJwk];
    let seen: EmaIdJagClaims | undefined;
    const { claims, redeem } = await setup({
      mapClaims: async ({ claims: mapped, requestedScope }) => {
        seen = mapped;
        return { userId: 'enterprise-user', scope: requestedScope, props: {} };
      },
    });
    const identity = { tenant: 'acme', aud_sub: 'local-42', amr: ['pwd', 'mfa'], acr: 'phr', auth_time: 1_000 };
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    await expect(redeem(await key.sign(claims(identity)))).resolves.toHaveProperty('status', 200);
    expect(seen).toMatchObject(identity);
    expectTypeOf(seen!.amr).toEqualTypeOf<string[] | undefined>();

    expect(warn).not.toHaveBeenCalled();

    const response = await redeem(await key.sign(claims({ tenant: 'acme', amr: 'pwd', auth_time: 'yesterday' })));
    expect(response.status).toBe(200);
    expect(reasons).toEqual([]);
    expect(seen).toMatchObject({ tenant: 'acme' });
    expect(seen).not.toHaveProperty('amr');
    expect(seen).not.toHaveProperty('auth_time');
    expect(warn).toHaveBeenCalledTimes(1);
    const message = String(warn.mock.calls[0][0]);
    expect(message).toContain(idp);
    expect(message).toContain('amr, auth_time');
    // Claim values are never logged.
    expect(message).not.toContain('pwd');
    expect(message).not.toContain('yesterday');
  });
});

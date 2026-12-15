import { describe, it, expect, beforeEach, afterEach, vi, type Mock } from 'vitest';
import {
  OAuthError,
  OAuthProvider as BaseOAuthProvider,
  getOAuthApi,
  type OAuthProviderOptions,
  type WagOptions,
  type WagRegistration,
} from '../src/oauth-provider';
import { WAG_CLIENT_ID, WAG_KEY_CACHE_MAX_ENTRIES } from '../src/wag/constants';
import {
  MockExecutionContext,
  TestApiHandler,
  createMockEnv,
  createMockRequest,
  testDefaultHandler,
  type TestEnv,
} from './test-helpers';

// The Workload Authorization Grant (draft-carleton-workload-authz-grant), exercised through
// the public token endpoint with grants shaped like the two Anthropic products that send them.

const AS_ISSUER = 'https://example.com';
const TOKEN_ENDPOINT = 'https://example.com/oauth/token';
const RESOURCE = 'https://example.com/api';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

// Claude Managed Agents: one issuer per customer; keys through OIDC discovery under it.
const MA_ISSUER = 'https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv';
const MA_DISCOVERY = `${MA_ISSUER}/.well-known/openid-configuration`;
const MA_JWKS = `${MA_ISSUER}/jwks.json`;

// Claude Tag: one issuer for every organization; `tenant` names the organization.
const TAG_ISSUER = 'https://identity.anthropic.com/agents';
const TAG_JWKS = 'https://identity.anthropic.com/agents/jwks.json';
const OUR_ORG = 'org_01Hx7rQkPzT9sN3mVbJw2eYd';
const OTHER_ORG = 'org_01OTHERORGANIZATION0000';

type OnError = NonNullable<OAuthProviderOptions<TestEnv>['onError']>;

interface SigningKey {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

async function generateEcKey(kid: string): Promise<SigningKey> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  return { kid, privateKey: pair.privateKey, publicJwk: { ...publicJwk, kid, alg: 'ES256', use: 'sig' } };
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

const encodeJson = (value: unknown) => base64Url(new TextEncoder().encode(JSON.stringify(value)));
const strip = (value: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined));

/** Signs a JWT with ES256. Header and claim fields are removed when set to `undefined`. */
async function signJwt(
  key: SigningKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {}
): Promise<string> {
  const fullHeader = strip({ alg: 'ES256', typ: 'oauth-wag+jwt', kid: key.kid, ...header });
  const signingInput = `${encodeJson(fullHeader)}.${encodeJson(strip(claims))}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key.privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64Url(new Uint8Array(signature))}`;
}

const now = () => Math.floor(Date.now() / 1000);

/** A grant shaped like Claude Managed Agents' documented example. */
function managedAgentsClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const iat = now();
  return {
    iss: MA_ISSUER,
    sub: `wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs`,
    aud: [AS_ISSUER],
    iat,
    nbf: iat - 15,
    exp: iat + 45,
    jti: crypto.randomUUID(),
    tenant: 'iss_abcdefghijklmnopqrstuv',
    workspace: 'wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ',
    agent_id: 'agent_011CYm1BLqPXpQRk5khsSXrs',
    nickname: 'Ticket triage',
    platform: 'managed_agents',
    ...overrides,
  };
}

/** A grant shaped like Claude Tag's documented example. */
function claudeTagClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const iat = now();
  return {
    iss: TAG_ISSUER,
    sub: `wimse://identity.anthropic.com/org/${OUR_ORG}/agent/cagt_01Mz4kVnXr8TqWb2pLsJ7hYe`,
    aud: [AS_ISSUER],
    iat,
    nbf: iat - 15,
    exp: iat + 600,
    jti: crypto.randomUUID(),
    tenant: OUR_ORG,
    agent_id: 'cagt_01Mz4kVnXr8TqWb2pLsJ7hYe',
    platform: 'slack',
    slack_channel_id: 'C01MZ4KVNXRT',
    ...overrides,
  };
}

function form(params: Record<string, string | undefined>): string {
  return new URLSearchParams(strip(params) as Record<string, string>).toString();
}

describe('Workload Authorization Grant', () => {
  let mockEnv: TestEnv;
  let mockCtx: MockExecutionContext;
  let onError: Mock<OnError>;
  let maKey: SigningKey;
  let tagKey: SigningKey;
  let strangerKey: SigningKey;
  /** What the mocked network serves, by URL. */
  let documents: Map<string, () => Response>;
  let fetchMock: Mock;
  let mapClaims: Mock<WagOptions<TestEnv>['mapClaims']>;
  let registrations: (iss: string) => WagRegistration[];

  function createProvider(
    options: Partial<OAuthProviderOptions<TestEnv>> = {},
    wag: Partial<WagOptions<TestEnv>> = {}
  ): BaseOAuthProvider<TestEnv> {
    return new BaseOAuthProvider<TestEnv>({
      apiRoute: ['/api/'],
      apiHandler: TestApiHandler,
      defaultHandler: testDefaultHandler,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      scopesSupported: ['read', 'write'],
      resourceMetadata: { resource: RESOURCE },
      onError,
      workloadAuthorizationGrant: {
        trustedIssuers: async ({ iss }) => registrations(iss),
        mapClaims,
        ...wag,
      },
      ...options,
    });
  }

  async function exchange(
    provider: BaseOAuthProvider<TestEnv>,
    assertion: string,
    params: Record<string, string | undefined> = {},
    headers: Record<string, string> = {}
  ): Promise<Response> {
    return provider.fetch(
      createMockRequest(
        TOKEN_ENDPOINT,
        'POST',
        { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
        form({ grant_type: JWT_BEARER, assertion, resource: RESOURCE, ...params })
      ),
      mockEnv,
      mockCtx
    );
  }

  /** Helpers over the same KV, to inspect stored tokens. */
  function helpers() {
    return getOAuthApi<TestEnv>(
      {
        apiRoute: '/api/',
        apiHandler: TestApiHandler,
        defaultHandler: testDefaultHandler,
        authorizeEndpoint: '/authorize',
        tokenEndpoint: '/oauth/token',
        resourceMetadata: { resource: RESOURCE },
      },
      mockEnv
    );
  }

  async function callApi(provider: BaseOAuthProvider<TestEnv>, accessToken: string): Promise<Response> {
    return provider.fetch(
      createMockRequest('https://example.com/api/whoami', 'GET', { Authorization: `Bearer ${accessToken}` }),
      mockEnv,
      mockCtx
    );
  }

  /** Expects a refusal, and returns the reason `onError` received. */
  async function expectRefused(response: Response, code = 'invalid_grant'): Promise<string | undefined> {
    expect(response.status).toBe(code === 'invalid_client' ? 401 : 400);
    const body = await response.json<{ error: string }>();
    expect(body.error).toBe(code);
    return onError.mock.calls[onError.mock.calls.length - 1]?.[0]?.internal?.reason;
  }

  beforeEach(async () => {
    vi.resetAllMocks();
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    mockEnv = createMockEnv();
    mockCtx = new MockExecutionContext();
    onError = vi.fn();
    maKey = await generateEcKey('ma-key-1');
    tagKey = await generateEcKey('tag-key-1');
    strangerKey = await generateEcKey('ma-key-1');

    documents = new Map<string, () => Response>([
      [MA_DISCOVERY, () => Response.json({ issuer: MA_ISSUER, jwks_uri: MA_JWKS })],
      [MA_JWKS, () => Response.json({ keys: [maKey.publicJwk] })],
      [TAG_JWKS, () => Response.json({ keys: [tagKey.publicJwk] })],
    ]);
    fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      return documents.get(url)?.() ?? new Response('not found', { status: 404 });
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(fetchMock as unknown as typeof fetch);

    registrations = (iss) => {
      if (iss === MA_ISSUER) return [{ issuer: MA_ISSUER }];
      if (iss === TAG_ISSUER)
        return [{ issuer: TAG_ISSUER, tenant: { claim: 'tenant', value: OUR_ORG }, jwksUri: TAG_JWKS }];
      return [];
    };
    mapClaims = vi.fn(async ({ agent, claims, requestedScope }) => ({
      scope: requestedScope.length > 0 ? requestedScope : ['read'],
      props: { principal: 'agent', subject: agent.subject, name: claims.nickname ?? null },
    }));
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('metadata', () => {
    it('advertises the jwt-bearer grant type and the WAG grant profile', async () => {
      const provider = createProvider();
      const response = await provider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const metadata = await response.json<Record<string, string[]>>();
      expect(metadata.grant_types_supported).toContain(JWT_BEARER);
      expect(metadata.authorization_grant_profiles_supported).toEqual(['urn:ietf:params:oauth:grant-profile:wag']);
    });

    it('advertises both profiles when ID-JAG is configured too', async () => {
      const provider = createProvider({
        enterpriseManagedAuthorization: {
          trustedIssuers: async () => null,
          mapClaims: async () => null,
        },
      });
      const response = await provider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const metadata = await response.json<Record<string, string[]>>();
      expect(metadata.authorization_grant_profiles_supported).toEqual([
        'urn:ietf:params:oauth:grant-profile:id-jag',
        'urn:ietf:params:oauth:grant-profile:wag',
      ]);
    });

    it('advertises neither without the option', async () => {
      const provider = createProvider({ workloadAuthorizationGrant: undefined });
      const response = await provider.fetch(
        createMockRequest('https://example.com/.well-known/oauth-authorization-server'),
        mockEnv,
        mockCtx
      );
      const metadata = await response.json<Record<string, unknown>>();
      expect(metadata.grant_types_supported).not.toContain(JWT_BEARER);
      expect(metadata.authorization_grant_profiles_supported).toBeUndefined();
    });
  });

  describe('Claude Managed Agents-shaped grants', () => {
    it('issues a short-lived token with no client and no refresh token', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(maKey, managedAgentsClaims()), { scope: 'read' });

      expect(response.status).toBe(200);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      const tokens = await response.json<Record<string, unknown>>();
      expect(tokens).toMatchObject({ token_type: 'bearer', expires_in: 300, scope: 'read', resource: RESOURCE });
      expect(tokens.refresh_token).toBeUndefined();

      // Discovery under the customer's issuer, then its JWKS.
      expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([MA_DISCOVERY, MA_JWKS]);

      const api = await callApi(provider, tokens.access_token as string);
      expect(api.status).toBe(200);
      expect((await api.json<any>()).user).toEqual({
        principal: 'agent',
        subject: managedAgentsClaims().sub,
        name: 'Ticket triage',
      });
    });

    it('gives the mapper the agent, every claim and the resource', async () => {
      const provider = createProvider();
      await exchange(provider, await signJwt(maKey, managedAgentsClaims()));

      const input = mapClaims.mock.calls[0][0];
      expect(input.agent).toMatchObject({ issuer: MA_ISSUER, subject: managedAgentsClaims().sub });
      expect(input.agent.tenant).toBeUndefined();
      expect(input.agent.userId).toMatch(/^wag-[A-Za-z0-9_-]{43}$/);
      expect(input.claims).toMatchObject({ workspace: 'wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ', platform: 'managed_agents' });
      expect(input.resource).toBe(RESOURCE);
      expect(input.requestedScope).toEqual([]);
    });

    it('records the reserved client ID and a per-agent user ID on the token', async () => {
      const provider = createProvider();
      const first = await (await exchange(provider, await signJwt(maKey, managedAgentsClaims()))).json<any>();
      const second = await (await exchange(provider, await signJwt(maKey, managedAgentsClaims()))).json<any>();
      const other = await (
        await exchange(provider, await signJwt(maKey, managedAgentsClaims({ sub: 'wimse://other/agent/agent_2' })))
      ).json<any>();

      const a = await helpers().unwrapToken(first.access_token);
      const b = await helpers().unwrapToken(second.access_token);
      const c = await helpers().unwrapToken(other.access_token);
      expect(a?.grant.clientId).toBe(WAG_CLIENT_ID);
      expect(a?.userId).toBe(b?.userId);
      expect(c?.userId).not.toBe(a?.userId);
    });

    it('accepts a never-seen agent with no registration step', async () => {
      const provider = createProvider();
      const response = await exchange(
        provider,
        await signJwt(maKey, managedAgentsClaims({ sub: 'wimse://x/agent/agent_new', agent_id: 'agent_new' }))
      );
      expect(response.status).toBe(200);
    });

    it('caches discovery and keys across requests', async () => {
      const provider = createProvider();
      await exchange(provider, await signJwt(maKey, managedAgentsClaims()));
      await exchange(provider, await signJwt(maKey, managedAgentsClaims()));
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
  });

  describe('Claude Tag-shaped grants', () => {
    it('accepts a grant from our organization', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(tagKey, claudeTagClaims()), { resource: undefined });
      expect(response.status).toBe(200);
      expect(mapClaims.mock.calls[0][0].agent.tenant).toBe(OUR_ORG);
    });

    it('refuses another organization under the same issuer', async () => {
      const provider = createProvider();
      const other = claudeTagClaims({
        tenant: OTHER_ORG,
        sub: `wimse://identity.anthropic.com/org/${OTHER_ORG}/agent/cagt_x`,
      });
      expect(await expectRefused(await exchange(provider, await signJwt(tagKey, other)))).toBe('issuer_not_trusted');
      expect(mapClaims).not.toHaveBeenCalled();
    });

    it('refuses a grant without the tenant claim', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(tagKey, claudeTagClaims({ tenant: undefined })));
      expect(await expectRefused(response)).toBe('issuer_not_trusted');
    });

    it('accepts the token endpoint URL as the audience', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(tagKey, claudeTagClaims({ aud: [TOKEN_ENDPOINT] })));
      expect(response.status).toBe(200);
    });

    it('keeps agents of different tenants apart', async () => {
      registrations = (iss) =>
        iss === TAG_ISSUER
          ? [
              { issuer: TAG_ISSUER, tenant: { claim: 'tenant', value: OUR_ORG }, jwksUri: TAG_JWKS },
              { issuer: TAG_ISSUER, tenant: { claim: 'tenant', value: OTHER_ORG }, jwksUri: TAG_JWKS },
            ]
          : [];
      const provider = createProvider();
      const sub = 'wimse://identity.anthropic.com/agent/same';
      await exchange(provider, await signJwt(tagKey, claudeTagClaims({ sub })));
      await exchange(provider, await signJwt(tagKey, claudeTagClaims({ sub, tenant: OTHER_ORG })));
      const [ours, theirs] = mapClaims.mock.calls.map(([input]) => input.agent);
      expect(ours.tenant).toBe(OUR_ORG);
      expect(theirs.tenant).toBe(OTHER_ORG);
      expect(ours.userId).not.toBe(theirs.userId);
    });
  });

  describe('refusals', () => {
    const cases: Array<[string, () => Promise<string>, string]> = [
      ['a JWT that is not a WAG', () => signJwt(maKey, managedAgentsClaims(), { typ: 'JWT' }), 'invalid_typ'],
      ['no typ', () => signJwt(maKey, managedAgentsClaims(), { typ: undefined }), 'invalid_typ'],
      [
        'an untrusted issuer',
        () => signJwt(maKey, managedAgentsClaims({ iss: 'https://evil.example' })),
        'issuer_not_trusted',
      ],
      [
        'another audience',
        () => signJwt(maKey, managedAgentsClaims({ aud: ['https://other.example'] })),
        'aud_mismatch',
      ],
      ['two audiences', () => signJwt(maKey, managedAgentsClaims({ aud: [AS_ISSUER, AS_ISSUER] })), 'invalid_claim'],
      [
        'an expired grant',
        () => signJwt(maKey, managedAgentsClaims({ iat: now() - 400, exp: now() - 100 })),
        'expired',
      ],
      ['a grant not yet valid', () => signJwt(maKey, managedAgentsClaims({ nbf: now() + 600 })), 'nbf_in_future'],
      [
        'a grant that lives too long',
        () => signJwt(maKey, managedAgentsClaims({ exp: now() + 3600 })),
        'lifetime_too_long',
      ],
      ['no jti', () => signJwt(maKey, managedAgentsClaims({ jti: undefined })), 'invalid_claim'],
      ['no sub', () => signJwt(maKey, managedAgentsClaims({ sub: undefined })), 'invalid_claim'],
      ['a cnf claim', () => signJwt(maKey, managedAgentsClaims({ cnf: { jkt: 'x' } })), 'unsupported_claim'],
      ['a bad signature', () => signJwt(strangerKey, managedAgentsClaims()), 'signature_failed'],
      ['an unknown kid', () => signJwt(maKey, managedAgentsClaims(), { kid: 'nope' }), 'no_matching_key'],
      ['an HMAC alg', () => signJwt(maKey, managedAgentsClaims(), { alg: 'HS256' }), 'invalid_alg'],
      ['alg none', () => signJwt(maKey, managedAgentsClaims(), { alg: 'none' }), 'invalid_alg'],
    ];

    for (const [name, build, reason] of cases) {
      it(`refuses ${name}`, async () => {
        const provider = createProvider();
        expect(await expectRefused(await exchange(provider, await build()))).toBe(reason);
        expect(mapClaims).not.toHaveBeenCalled();
      });
    }

    it('refuses a replayed grant', async () => {
      const provider = createProvider();
      const assertion = await signJwt(maKey, managedAgentsClaims());
      expect((await exchange(provider, assertion)).status).toBe(200);
      expect(await expectRefused(await exchange(provider, assertion))).toBe('replayed');
    });

    it('refuses an RS256 grant when the registration allows only ES256', async () => {
      const pair = (await crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true,
        ['sign', 'verify']
      )) as CryptoKeyPair;
      const header = encodeJson({ alg: 'RS256', typ: 'oauth-wag+jwt', kid: 'rsa' });
      const input = `${header}.${encodeJson(managedAgentsClaims())}`;
      const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(input));
      const provider = createProvider();
      const response = await exchange(provider, `${input}.${base64Url(new Uint8Array(signature))}`);
      expect(await expectRefused(response)).toBe('invalid_alg');
    });

    it('refuses when the grant matches more than one registration', async () => {
      registrations = () => [
        { issuer: MA_ISSUER },
        { issuer: MA_ISSUER, tenant: { claim: 'platform', value: 'managed_agents' } },
      ];
      const provider = createProvider();
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'ambiguous_registration'
      );
    });

    it('refuses when the registration a grant matches is malformed', async () => {
      registrations = () => [{ issuer: MA_ISSUER, jwksUri: 'http://insecure.example/jwks.json' }];
      const provider = createProvider();
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'invalid_registration'
      );
    });

    it('refuses when the resolver throws, and says so rather than blaming the issuer', async () => {
      const outage = new Error('db down');
      const provider = createProvider({}, { trustedIssuers: async () => Promise.reject(outage) });
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'resolver_threw'
      );
      expect(onError.mock.calls[onError.mock.calls.length - 1][0].internal?.detail).toMatchObject({
        iss: MA_ISSUER,
        cause: outage,
      });
    });

    it('refuses a grant for a resource this server does not host', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(maKey, managedAgentsClaims()), {
        resource: 'https://elsewhere.example/mcp',
      });
      expect(response.status).toBe(400);
      expect((await response.json<any>()).error).toBe('invalid_target');
    });
  });

  describe('keys', () => {
    it('refuses a discovery document that names another issuer', async () => {
      documents.set(MA_DISCOVERY, () => Response.json({ issuer: 'https://evil.example', jwks_uri: MA_JWKS }));
      const provider = createProvider();
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'discovery_invalid'
      );
    });

    it('does not follow a redirect from the discovery document', async () => {
      documents.set(
        MA_DISCOVERY,
        () => new Response(null, { status: 302, headers: { Location: 'https://evil.example' } })
      );
      const provider = createProvider();
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'discovery_failed'
      );
      expect(fetchMock.mock.calls[0][1]).toMatchObject({ redirect: 'manual' });
    });

    it('refetches keys on an unknown kid to follow rotation', async () => {
      const provider = createProvider();
      expect((await exchange(provider, await signJwt(maKey, managedAgentsClaims()))).status).toBe(200);

      // Past the cool-down that stops random `kid`s from hammering the issuer's JWKS endpoint.
      const later = Date.now() + 31_000;
      vi.spyOn(Date, 'now').mockReturnValue(later);
      const rotated = await generateEcKey('ma-key-2');
      documents.set(MA_JWKS, () => Response.json({ keys: [rotated.publicJwk] }));
      expect((await exchange(provider, await signJwt(rotated, managedAgentsClaims()))).status).toBe(200);
    });

    it('uses keys given inline without fetching anything', async () => {
      const inline = await generateEcKey('inline');
      registrations = (iss) =>
        iss === 'https://widp.example.net' ? [{ issuer: iss, jwks: { keys: [inline.publicJwk] } }] : [];
      const provider = createProvider();
      const response = await exchange(
        provider,
        await signJwt(inline, managedAgentsClaims({ iss: 'https://widp.example.net' }))
      );
      expect(response.status).toBe(200);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });

  describe('typ', () => {
    it('compares typ as a media type: case-insensitive, application/ prefix optional', async () => {
      const provider = createProvider();
      const response = await exchange(
        provider,
        await signJwt(maKey, managedAgentsClaims(), { typ: 'application/OAuth-WAG+JWT' })
      );
      expect(response.status).toBe(200);
    });
  });

  describe('scope and policy', () => {
    it('limits the requested scope to the grant’s scope claim', async () => {
      const provider = createProvider();
      const response = await exchange(provider, await signJwt(maKey, managedAgentsClaims({ scope: 'read' })), {
        scope: 'read write',
      });
      expect(mapClaims.mock.calls[0][0].requestedScope).toEqual(['read']);
      expect((await response.json<any>()).scope).toBe('read');
    });

    it('limits the mapper’s scopes to the grant’s scope claim too', async () => {
      const provider = createProvider({}, { mapClaims: async () => ({ scope: ['read', 'write'], props: {} }) });
      const response = await exchange(provider, await signJwt(maKey, managedAgentsClaims({ scope: 'read' })));
      expect((await response.json<any>()).scope).toBe('read');
    });

    it('refuses when the mapper returns null', async () => {
      const provider = createProvider({}, { mapClaims: async () => null });
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'mapper_denied'
      );
    });

    it('sends an OAuthError the mapper throws', async () => {
      const provider = createProvider(
        {},
        {
          mapClaims: async () => {
            throw new OAuthError('invalid_scope', { description: 'Ask your administrator for tickets:write' });
          },
        }
      );
      const response = await exchange(provider, await signJwt(maKey, managedAgentsClaims()));
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({
        error: 'invalid_scope',
        error_description: 'Ask your administrator for tickets:write',
      });
    });

    it('refuses when the mapper throws anything else, and reports what it threw', async () => {
      const bug = new Error('bug');
      const provider = createProvider({}, { mapClaims: async () => Promise.reject(bug) });
      expect(await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())))).toBe(
        'mapper_threw'
      );
      expect(onError.mock.calls[onError.mock.calls.length - 1][0].internal?.detail).toMatchObject({ cause: bug });
    });

    it('uses the token lifetime from the options or the mapper', async () => {
      const configured = createProvider({}, { accessTokenTTL: 120 });
      expect(
        (await (await exchange(configured, await signJwt(maKey, managedAgentsClaims()))).json<any>()).expires_in
      ).toBe(120);

      const mapped = createProvider({}, { mapClaims: async () => ({ scope: [], props: {}, accessTokenTTL: 200 }) });
      expect((await (await exchange(mapped, await signJwt(maKey, managedAgentsClaims()))).json<any>()).expires_in).toBe(
        200
      );
    });

    it('takes a grant whose timestamps have fractions of a second', async () => {
      // A fixed clock, part-way through a second, so the lifetimes below are exact.
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(1_800_000_000_400);
      try {
        const provider = createProvider({}, { accessTokenTTL: 3600 });
        const iat = Date.now() / 1000;
        const assertion = await signJwt(maKey, managedAgentsClaims({ iat, nbf: iat - 15.5, exp: iat + 45.25 }));
        const put = vi.spyOn(mockEnv.OAUTH_KV, 'put');

        const response = await exchange(provider, assertion);
        expect(response.status).toBe(200);
        // The grant has 45.65 seconds left; the token gets that plus five minutes, in whole seconds.
        expect((await response.json<any>()).expires_in).toBe(345);
        // Every lifetime handed to storage is whole seconds too, the replay marker's included.
        const ttls = put.mock.calls.map(([, , options]) => options?.expirationTtl);
        expect(ttls.length).toBeGreaterThan(0);
        expect(ttls.every((ttl) => ttl === undefined || Number.isInteger(ttl))).toBe(true);
        expect(await expectRefused(await exchange(provider, assertion))).toBe('replayed');
      } finally {
        vi.useRealTimers();
      }
    });

    it('never lets a token outlive its grant by more than five minutes, whatever lifetime is configured', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        const expiresIn = async (provider: BaseOAuthProvider<TestEnv>, assertion: string) =>
          (await (await exchange(provider, assertion)).json<any>()).expires_in;

        // An hour is configured; a 45-second grant gets 45 seconds plus the five minutes.
        const configured = createProvider({}, { accessTokenTTL: 3600 });
        expect(await expiresIn(configured, await signJwt(maKey, managedAgentsClaims()))).toBe(345);
        // The same for a lifetime the mapper asks for, and it follows the grant: ten minutes plus five.
        const mapped = createProvider({}, { mapClaims: async () => ({ scope: [], props: {}, accessTokenTTL: 3600 }) });
        expect(await expiresIn(mapped, await signJwt(tagKey, claudeTagClaims()))).toBe(900);
        // The default lifetime is never cut short.
        expect(await expiresIn(createProvider(), await signJwt(maKey, managedAgentsClaims()))).toBe(300);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  describe('clients', () => {
    async function registerClient(provider: BaseOAuthProvider<TestEnv>) {
      const response = await provider.fetch(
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
      return response.json<{ client_id: string; client_secret: string }>();
    }

    it('accepts a WAG from a client that authenticates, and still records the reserved client ID', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const basic = `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`;
      const response = await exchange(
        provider,
        await signJwt(maKey, managedAgentsClaims()),
        {},
        { Authorization: basic }
      );
      expect(response.status).toBe(200);
      const token = await helpers().unwrapToken((await response.json<any>()).access_token);
      expect(token?.grant.clientId).toBe(WAG_CLIENT_ID);
    });

    it('refuses a WAG from a client that fails authentication', async () => {
      const provider = createProvider();
      const client = await registerClient(provider);
      const basic = `Basic ${btoa(`${client.client_id}:wrong`)}`;
      const response = await exchange(
        provider,
        await signJwt(maKey, managedAgentsClaims()),
        {},
        { Authorization: basic }
      );
      await expectRefused(response, 'invalid_client');
    });

    it('still requires a client for jwt-bearer when WAG is not configured', async () => {
      const provider = createProvider({ workloadAuthorizationGrant: undefined });
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())), 'invalid_client');
    });
  });

  describe('alongside ID-JAG', () => {
    const idpIssuer = 'https://idp.example.com';
    let idpKey: SigningKey;

    beforeEach(async () => {
      idpKey = await generateEcKey('idp');
      documents.set(`${idpIssuer}/jwks.json`, () => Response.json({ keys: [idpKey.publicJwk] }));
    });

    function bothProvider() {
      return createProvider({
        enterpriseManagedAuthorization: {
          trustedIssuers: async ({ iss }) =>
            iss === idpIssuer ? { issuer: idpIssuer, jwksUri: `${idpIssuer}/jwks.json`, algorithms: ['ES256'] } : null,
          mapClaims: async ({ claims }) => ({
            userId: 'employee',
            scope: [],
            props: { principal: 'person', sub: claims.sub },
          }),
        },
      });
    }

    async function idJag(clientId: string) {
      return signJwt(
        idpKey,
        {
          iss: idpIssuer,
          sub: 'employee-1',
          aud: AS_ISSUER,
          client_id: clientId,
          jti: crypto.randomUUID(),
          iat: now(),
          exp: now() + 120,
        },
        { typ: 'oauth-id-jag+jwt' }
      );
    }

    it('routes each assertion by its typ', async () => {
      const provider = bothProvider();
      const client = await (
        await provider.fetch(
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
        )
      ).json<{ client_id: string; client_secret: string }>();
      const basic = `Basic ${btoa(`${client.client_id}:${client.client_secret}`)}`;

      const person = await exchange(provider, await idJag(client.client_id), {}, { Authorization: basic });
      expect(person.status).toBe(200);
      const agent = await exchange(provider, await signJwt(maKey, managedAgentsClaims()));
      expect(agent.status).toBe(200);

      const personApi = await (await callApi(provider, (await person.json<any>()).access_token)).json<any>();
      const agentApi = await (await callApi(provider, (await agent.json<any>()).access_token)).json<any>();
      expect(personApi.user.principal).toBe('person');
      expect(agentApi.user.principal).toBe('agent');
    });

    it('keeps requiring a client for an ID-JAG', async () => {
      const provider = bothProvider();
      await expectRefused(await exchange(provider, await idJag('someone')), 'invalid_client');
    });
  });

  describe('review fixes', () => {
    it('keeps agents’ grants when purgeExpiredData() sweeps orphaned grants', async () => {
      const provider = createProvider();
      const { access_token } = await (
        await exchange(provider, await signJwt(maKey, managedAgentsClaims()))
      ).json<any>();
      const result = await helpers().purgeExpiredData();
      expect(result.grantsPurged).toBe(0);
      expect((await callApi(provider, access_token)).status).toBe(200);
    });

    it('accepts a grant whose exp passed within the clock skew', async () => {
      const provider = createProvider();
      const iat = now() - 50;
      const response = await exchange(
        provider,
        await signJwt(maKey, managedAgentsClaims({ iat, nbf: iat, exp: now() - 5 }))
      );
      expect(response.status).toBe(200);
    });

    it('reports an OAuthError from the mapper under the WAG category', async () => {
      const provider = createProvider(
        {},
        {
          mapClaims: async () => {
            throw new OAuthError('invalid_scope', { description: 'no' });
          },
        }
      );
      await exchange(provider, await signJwt(maKey, managedAgentsClaims()));
      expect(onError.mock.calls[0][0].internal).toMatchObject({
        category: 'workload-authorization-grant',
        reason: 'mapper_oauth_error',
      });
    });

    it('does not let one tenant’s malformed registration refuse another tenant', async () => {
      registrations = (iss) =>
        iss === TAG_ISSUER
          ? [
              { issuer: TAG_ISSUER, tenant: { claim: 'tenant', value: '' } },
              { issuer: TAG_ISSUER, tenant: { claim: 'tenant', value: OUR_ORG }, jwksUri: TAG_JWKS },
            ]
          : [];
      const provider = createProvider();
      expect((await exchange(provider, await signJwt(tagKey, claudeTagClaims()))).status).toBe(200);
    });

    it('waits before retrying a failed discovery', async () => {
      documents.set(MA_DISCOVERY, () => new Response('down', { status: 503 }));
      const provider = createProvider();
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())));
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims())));
      expect(fetchMock.mock.calls.filter(([url]) => url === MA_DISCOVERY)).toHaveLength(1);
    });
  });

  describe('second review fixes', () => {
    it('keeps refusing a replayed grant for as long as the grant is accepted', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        const provider = createProvider();
        // A 45-second grant, as Claude Managed Agents signs.
        const assertion = await signJwt(maKey, managedAgentsClaims());
        expect((await exchange(provider, assertion)).status).toBe(200);
        // Past the grant's `exp` and KV's 60-second floor, but inside the clock skew.
        vi.setSystemTime(Date.now() + 70_000);
        expect(await expectRefused(await exchange(provider, assertion))).toBe('replayed');
      } finally {
        vi.useRealTimers();
      }
    });

    it('lets the exchangeToken() helper exchange an agent’s token', async () => {
      const provider = createProvider();
      const { access_token } = await (
        await exchange(provider, await signJwt(maKey, managedAgentsClaims()), { scope: 'read write' })
      ).json<any>();

      const exchanged = await helpers().exchangeToken({ subjectToken: access_token, scope: ['read'] });
      expect(exchanged.scope).toBe('read');
      const summary = await helpers().unwrapToken(exchanged.access_token);
      const original = await helpers().unwrapToken(access_token);
      expect(summary?.grant.clientId).toBe(WAG_CLIENT_ID);
      expect(summary?.userId).toBe(original?.userId);
      expect((await callApi(provider, exchanged.access_token)).status).toBe(200);
    });

    it('bounds what it remembers about issuers', async () => {
      // A resolver that trusts every issuer under a prefix, as a server open to any customer might.
      const prefix = 'https://identity.anthropic.com/issuers/';
      registrations = (iss) => (iss.startsWith(prefix) ? [{ issuer: iss }] : []);
      const provider = createProvider();
      const discoveryFetches = (issuer: string) =>
        fetchMock.mock.calls.filter(([url]) => url === `${issuer}/.well-known/openid-configuration`).length;

      // The first issuer's discovery fails and is remembered, so it is not asked again at once.
      const first = `${prefix}iss_first`;
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims({ iss: first }))));
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims({ iss: first }))));
      expect(discoveryFetches(first)).toBe(1);

      // More distinct issuers than the cache keeps push the first one out.
      for (let i = 0; i < WAG_KEY_CACHE_MAX_ENTRIES; i++) {
        await exchange(provider, await signJwt(maKey, managedAgentsClaims({ iss: `${prefix}iss_${i}` })));
      }
      await expectRefused(await exchange(provider, await signJwt(maKey, managedAgentsClaims({ iss: first }))));
      expect(discoveryFetches(first)).toBe(2);
    });
  });

  describe('typ per registration', () => {
    it('refuses another typ unless the registration lists it', async () => {
      const provider = createProvider();
      const assertion = await signJwt(tagKey, claudeTagClaims(), { typ: 'JWT' });
      expect(await expectRefused(await exchange(provider, assertion))).toBe('invalid_typ');

      registrations = (iss) =>
        iss === TAG_ISSUER
          ? [
              {
                issuer: TAG_ISSUER,
                tenant: { claim: 'tenant', value: OUR_ORG },
                jwksUri: TAG_JWKS,
                typ: ['oauth-wag+jwt', 'JWT'],
              },
            ]
          : [];
      const listed = createProvider();
      expect((await exchange(listed, await signJwt(tagKey, claudeTagClaims(), { typ: 'jwt' }))).status).toBe(200);
      expect((await exchange(listed, await signJwt(tagKey, claudeTagClaims(), { typ: 'at+jwt' }))).status).toBe(400);
    });

    it('accepts a Workers oidc_tokens-shaped token from a trusted account', async () => {
      const account = 'https://oidc.cloudflare.com/accounts/0123456789abcdef0123456789abcdef';
      const workerKey = await generateEcKey('cf-1');
      registrations = (iss) =>
        iss === account ? [{ issuer: iss, jwks: { keys: [workerKey.publicJwk] }, typ: ['JWT'] }] : [];
      const provider = createProvider();
      const iat = now();
      const token = await signJwt(
        workerKey,
        {
          iss: account,
          sub: 'worker:0f8b6a7e2d',
          aud: AS_ISSUER,
          iat,
          nbf: iat,
          exp: iat + 300,
          jti: crypto.randomUUID(),
          execution: 'deployed',
          worker_id: '0f8b6a7e2d',
          version_id: 'v1',
        },
        { typ: 'JWT' }
      );
      expect((await exchange(provider, token)).status).toBe(200);
      expect(mapClaims.mock.calls[0][0].agent.subject).toBe('worker:0f8b6a7e2d');
    });
  });

  describe('configuration', () => {
    it('requires trustedIssuers and mapClaims functions', () => {
      expect(() => createProvider({}, { trustedIssuers: undefined as any })).toThrow(/trustedIssuers/);
      expect(() => createProvider({}, { mapClaims: undefined as any })).toThrow(/mapClaims/);
    });

    it('requires a storable access token lifetime', () => {
      expect(() => createProvider({}, { accessTokenTTL: 30 })).toThrow(/accessTokenTTL/);
    });
  });
});

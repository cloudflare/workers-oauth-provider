import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestHarness } from 'wrangler';

// The whole example in workerd: an AI agent on Cloudflare Workers, its platform, the authorization
// server, the MCP server, the Access bridge, and stand-ins for what local development lacks
// (Cloudflare's OIDC issuer, Workers AI, and an MCP server behind Access).
// Run with `npx vitest run examples/workload-agents --reporter=verbose`.

const DIR = './examples/workload-agents';
const AUTH_ISSUER = 'https://auth.example.com';
const MCP = 'https://mcp.example.com/mcp';
const BRIDGE = 'https://bridge.example.com/mcp';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ACCESS_TEAM = 'https://example-team.cloudflareaccess.com';
const ACCESS_AUD = 'example-access-application-aud';
const REDIRECT_URI = 'https://client.example/callback';

// The account, and the Workers in it that the authorization server lets in.
const ACCOUNT_ID = '0123456789abcdef0123456789abcdef';
const CLOUDFLARE_ISSUER = `https://oidc.cloudflare.com/accounts/${ACCOUNT_ID}`;
const AGENT_WORKER_ID = '7c1e0b3a9f2d4e6b8a1c3e5f7a9b1d3f';
const STRANGER_WORKER_ID = 'ffff0000ffff0000ffff0000ffff0000';
const AGENT = `worker:${AGENT_WORKER_ID}`;
const READER = 'worker:5b2d0c4e6f8a0b2c4d6e8f0a2b4c6d8e';

// The agents' platform, a Workload Identity Provider, and the agents it names.
const PLATFORM = 'https://platform.example.com';
const RELEASE_BOT = `${PLATFORM}/agents/release-bot`;
const RETIRED_BOT = `${PLATFORM}/agents/retired-bot`;

// Fresh keys each run: the stand-in OIDC issuer's, and one standing in for Access's.
const oidcKey = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
  'sign',
  'verify',
])) as CryptoKeyPair;
const json = (value: unknown) => JSON.parse(JSON.stringify(value));
const OIDC_SIGNING_KEY = JSON.stringify(await crypto.subtle.exportKey('jwk', oidcKey.privateKey));
const CLOUDFLARE_OIDC_JWKS = json({
  keys: [{ ...(await crypto.subtle.exportKey('jwk', oidcKey.publicKey)), kid: 'cf-test-1', alg: 'ES256', use: 'sig' }],
});
const platformKey = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
  'sign',
  'verify',
])) as CryptoKeyPair;
const PLATFORM_SIGNING_KEY = JSON.stringify({
  ...(await crypto.subtle.exportKey('jwk', platformKey.privateKey)),
  kid: 'platform-1',
});
const PLATFORM_JWKS = json({
  keys: [
    { ...(await crypto.subtle.exportKey('jwk', platformKey.publicKey)), kid: 'platform-1', alg: 'ES256', use: 'sig' },
  ],
});
const rsa = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};
const accessKey = (await crypto.subtle.generateKey(rsa, true, ['sign', 'verify'])) as CryptoKeyPair;
const forgerKey = (await crypto.subtle.generateKey(rsa, true, ['sign', 'verify'])) as CryptoKeyPair;
const ACCESS_JWKS = json({
  keys: [{ ...(await crypto.subtle.exportKey('jwk', accessKey.publicKey)), kid: 'access-1' }],
});
const access = { ACCESS_TEAM_DOMAIN: ACCESS_TEAM, ACCESS_AUD, ACCESS_JWKS };

const harness = createTestHarness({
  workers: [
    {
      configPath: `${DIR}/auth-server/wrangler.jsonc`,
      vars: {
        ...access,
        CLOUDFLARE_ACCOUNT_ID: ACCOUNT_ID,
        CLOUDFLARE_WORKER_SUBJECTS: `${AGENT} ${READER}`,
        CLOUDFLARE_OIDC_JWKS,
        PLATFORM_ISSUERS: PLATFORM,
        PLATFORM_JWKS,
        WRITER_AGENTS: [
          { issuer: PLATFORM, subject: RELEASE_BOT },
          { issuer: CLOUDFLARE_ISSUER, subject: AGENT },
        ],
        BLOCKED_AGENTS: [{ issuer: PLATFORM, subject: RETIRED_BOT }],
      },
    },
    {
      configPath: `${DIR}/demo-platform/wrangler.jsonc`,
      vars: {
        ISSUER: PLATFORM,
        CLOUDFLARE_ACCOUNT_ID: ACCOUNT_ID,
        CLOUDFLARE_OIDC_JWKS,
        // One Worker, two agents.
        AGENTS: { [AGENT]: [{ agent: 'release-bot', nickname: 'Release bot' }, { agent: 'retired-bot' }] },
      },
      secrets: { SIGNING_KEY: PLATFORM_SIGNING_KEY },
    },
    { configPath: `${DIR}/mcp-server/wrangler.jsonc` },
    {
      configPath: `${DIR}/access-bridge/wrangler.jsonc`,
      // The agent Worker may call `whoami` upstream; no rule covers anyone else.
      vars: { TOOL_RULES: [{ issuer: CLOUDFLARE_ISSUER, subject: AGENT, tools: ['whoami'] }] },
      secrets: { ACCESS_CLIENT_ID: 'bridge.access', ACCESS_CLIENT_SECRET: 'bridge-secret' },
      bindingOverrides: { UPSTREAM: 'access-protected-upstream' },
    },
    {
      config: {
        name: 'wag-agent',
        main: `${DIR}/e2e/agent.ts`,
        compatibility_date: '2026-07-29',
        vars: { ...access, MCP_URL: MCP, PLATFORM_URL: PLATFORM, GRANT_AUDIENCE: AUTH_ISSUER },
        services: [
          // The Worker's identity is minted for its platform, as its `oidc_tokens` binding would be.
          {
            binding: 'IDENTITY',
            service: 'cloudflare-oidc',
            entrypoint: 'WorkerIdentity',
            props: { audience: PLATFORM },
          },
          {
            binding: 'IDENTITY_STRANGER',
            service: 'cloudflare-oidc',
            entrypoint: 'WorkerIdentity',
            props: { audience: PLATFORM, workerId: STRANGER_WORKER_ID },
          },
          { binding: 'AUTH', service: 'wag-auth-server' },
          { binding: 'MCP', service: 'wag-mcp-server' },
          { binding: 'PLATFORM', service: 'wag-demo-platform' },
        ],
      },
    },
    {
      config: {
        name: 'cloudflare-oidc',
        main: `${DIR}/e2e/cloudflare-oidc.ts`,
        compatibility_date: '2026-07-29',
        vars: {
          ISSUER: CLOUDFLARE_ISSUER,
          SIGNING_KEY: OIDC_SIGNING_KEY,
          AUDIENCE: AUTH_ISSUER,
          WORKER_ID: AGENT_WORKER_ID,
        },
      },
    },
    {
      config: {
        name: 'access-protected-upstream',
        main: `${DIR}/e2e/access-protected-upstream.ts`,
        compatibility_date: '2026-07-29',
        vars: { SERVICE_TOKEN_ID: 'bridge.access', SERVICE_TOKEN_SECRET: 'bridge-secret' },
      },
    },
  ],
});
const auth = harness.getWorker('wag-auth-server');
const mcp = harness.getWorker('wag-mcp-server');
const bridge = harness.getWorker('wag-access-bridge');
const agent = harness.getWorker('wag-agent');
const platform = harness.getWorker('wag-demo-platform');
const oidc = harness.getWorker<Cloudflare.Env, typeof import('./e2e/cloudflare-oidc')>('cloudflare-oidc');

beforeAll(() => harness.listen());
afterAll(() => harness.close());

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
  refresh_token?: string;
}

/** An identity token as Cloudflare would sign it for a Worker in the account. */
async function workerToken(subject = AGENT, audience = AUTH_ISSUER): Promise<string> {
  return (await oidc.getExport()).tokenFor(subject, audience);
}

/** The exchange the agent makes: its identity token for an access token, with no client. */
function exchange(assertion: string, params: Record<string, string> = {}) {
  return auth.fetch(`${AUTH_ISSUER}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: JWT_BEARER, assertion, resource: MCP, ...params }),
  });
}

async function accessToken(subject = AGENT, params: Record<string, string> = {}) {
  const response = await exchange(await workerToken(subject), params);
  expect(response.status).toBe(200);
  return (await response.json()) as TokenResponse;
}

/** One MCP JSON-RPC call. */
function rpc(worker: typeof mcp, url: string, token: string, method: string, params: Record<string, unknown> = {}) {
  return worker.fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
}

async function callTool(worker: typeof mcp, url: string, token: string, name: string, args = {}) {
  return (await (await rpc(worker, url, token, 'tools/call', { name, arguments: args })).json()) as {
    result?: { structuredContent: any };
    error?: { code: number; message: string };
  };
}

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const encodeJson = (value: unknown) => base64Url(new TextEncoder().encode(JSON.stringify(value)));

/** A JWT like the one Access adds as `Cf-Access-Jwt-Assertion` after signing a person in. */
async function accessJwt(email: string, key = accessKey.privateKey): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const input = `${encodeJson({ alg: 'RS256', kid: 'access-1', typ: 'JWT' })}.${encodeJson({
    iss: ACCESS_TEAM,
    aud: [ACCESS_AUD],
    email,
    sub: crypto.randomUUID(),
    iat: now,
    exp: now + 600,
  })}`;
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(input));
  return `${input}.${base64Url(new Uint8Array(signature))}`;
}

/** Give the agent a task, as a person Access signed in. `as` picks one of the Worker's other identities. */
function askAgent(task: string, headers: Record<string, string>, as?: string) {
  return agent.fetch('https://agent.example.com/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ task, agent: as }),
  });
}

/** An MCP client's authorization code flow, as far as `/authorize` answers it, with the given headers. */
async function authorize(headers: Record<string, string>, scope = 'mcp:read') {
  const client = (await (
    await auth.fetch(`${AUTH_ISSUER}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none' }),
    })
  ).json()) as { client_id: string };
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const challenge = base64Url(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
  );
  const url = new URL(`${AUTH_ISSUER}/authorize`);
  for (const [name, value] of Object.entries({
    response_type: 'code',
    client_id: client.client_id,
    redirect_uri: REDIRECT_URI,
    scope,
    state: 'xyz',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    resource: MCP,
  }))
    url.searchParams.set(name, value);
  const response = await auth.fetch(url, { redirect: 'manual', headers });
  return { response, clientId: client.client_id, verifier };
}

/** The consent page `/authorize` showed: its form's handle, and the cookie that ties it to this browser. */
async function consentPage(response: { text(): Promise<string>; headers: { getSetCookie(): string[] } }) {
  const html = await response.text();
  const cookies = response.headers.getSetCookie().map((cookie) => cookie.split(';')[0]);
  return { html, handle: /name="handle" value="([^"]+)"/.exec(html)?.[1] ?? '', cookie: cookies.join('; ') };
}

/** Answer the consent page, as the browser that was shown it or as someone else. */
function answerConsent(
  page: { handle: string; cookie: string },
  headers: Record<string, string>,
  answer: { decision: 'approve' | 'deny'; scope?: string[]; cookie?: boolean }
) {
  const form = new URLSearchParams({ handle: page.handle, decision: answer.decision });
  for (const scope of answer.scope ?? ['mcp:read']) form.append('scope', scope);
  return auth.fetch(`${AUTH_ISSUER}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(answer.cookie === false ? {} : { Cookie: page.cookie }),
      ...headers,
    },
    body: form,
  });
}

/** Trade an authorization code for tokens, as the client. */
async function redeem(code: string, clientId: string, verifier: string) {
  const response = await auth.fetch(`${AUTH_ISSUER}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: clientId,
      code_verifier: verifier,
      resource: MCP,
    }),
  });
  return (await response.json()) as TokenResponse;
}

describe('an AI agent on Cloudflare Workers', () => {
  it('does a task a person gave it through Access, calling the MCP server as itself', async () => {
    const response = await askAgent('Check who you are on the MCP server, then leave a note that you checked in.', {
      'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com'),
    });
    expect(response.status).toBe(200);
    const run = (await response.json()) as {
      askedBy: string;
      answer: string;
      steps: any[];
      events: Array<{ kind: string; ok: boolean; detail?: any }>;
    };

    expect(run.askedBy).toBe('ada@example.com');
    expect(run.steps.map((step) => step.tool)).toEqual(['whoami', 'write_note']);
    // The MCP server saw the agent its platform named, not the person who asked.
    expect(run.steps[0].result).toEqual({
      principal: {
        type: 'agent',
        issuer: PLATFORM,
        subject: RELEASE_BOT,
        name: 'Release bot',
        platform: 'workers-demo-platform',
      },
      scope: ['mcp:read', 'mcp:write'],
    });
    expect(run.steps[1].result).toMatchObject({ stored: true, by: { subject: RELEASE_BOT } });
    expect(run.answer).toBe(`I am ${RELEASE_BOT}, and I left a note.`);
  });

  it('gets a real Workload Authorization Grant, rooted in the identity Cloudflare signed for its Worker', async () => {
    const response = await askAgent('anything', { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') });
    const { events } = (await response.json()) as { events: Array<{ kind: string; ok: boolean; detail?: any }> };

    // What the Worker shows its platform: Cloudflare's token, an identity token for the platform alone.
    const identity = events.find((event) => event.kind === 'identity')!;
    expect(identity.detail.header.typ).toBe('JWT');
    expect(identity.detail.claims).toMatchObject({ iss: CLOUDFLARE_ISSUER, sub: AGENT, aud: PLATFORM });

    // What the agent shows the authorization server: the platform's grant, typed as the draft requires.
    const grant = events.find((event) => event.kind === 'grant')!;
    expect(grant.detail.header).toMatchObject({ alg: 'ES256', typ: 'oauth-wag+jwt' });
    expect(grant.detail.claims).toMatchObject({ iss: PLATFORM, sub: RELEASE_BOT, aud: [AUTH_ISSUER], worker: AGENT });
    expect(grant.detail.claims.exp - grant.detail.claims.iat).toBe(60);
  });

  it('refuses a task from someone Access did not sign in', async () => {
    expect((await askAgent('anything', {})).status).toBe(403);
    const forged = await accessJwt('mallory@example.com', forgerKey.privateKey);
    expect((await askAgent('anything', { 'Cf-Access-Jwt-Assertion': forged })).status).toBe(403);
  });

  it('reports a refused agent with the steps that show why, not a bare error', async () => {
    type Run = { error: string; events: Array<{ kind: string; ok: boolean; detail?: any }> };
    const ask = async (as: string) => {
      const response = await askAgent(
        'anything',
        { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') },
        as
      );
      expect(response.status).toBe(502);
      return (await response.json()) as Run;
    };

    // An agent the authorization server's policy blocks gets its grant, and is refused at the exchange.
    const retired = await ask('retired');
    expect(retired.error).toBe('The authorization server refused this agent');
    expect(retired.events.find((event) => event.kind === 'grant')?.detail.claims.sub).toBe(RETIRED_BOT);
    expect(retired.events.find((event) => event.kind === 'exchange')).toMatchObject({
      ok: false,
      detail: { status: 400, response: { error: 'invalid_grant' } },
    });

    // A Worker the platform never enrolled gets no grant at all, so it has nothing to present.
    const stranger = await ask('stranger');
    expect(stranger.error).toBe('The platform refused: not_enrolled');
    expect(stranger.events.filter((event) => event.kind === 'identity').map((event) => event.ok)).toEqual([
      true,
      false,
    ]);
    expect(stranger.events.some((event) => event.kind === 'grant' || event.kind === 'exchange')).toBe(false);
  });

  it('is refused each way someone might try to break in', async () => {
    const tryAttack = async (body: Record<string, unknown>) => {
      const response = await agent.fetch('https://agent.example.com/attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') },
        body: JSON.stringify(body),
      });
      expect(response.status).toBe(200);
      const { events } = (await response.json()) as { events: Array<{ kind: string; title: string; detail?: any }> };
      return {
        grants: events.filter((event) => event.kind === 'grant').map((event) => event.detail.claims),
        exchanges: events
          .filter((event) => event.kind === 'exchange')
          .map((event) => event.detail.response.error ?? 'ok'),
      };
    };

    // The same grant twice: the first exchange works, the second is a replay.
    expect((await tryAttack({ kind: 'replay' })).exchanges).toEqual(['ok', 'invalid_grant']);
    // A genuine grant the platform signed for this agent, but for a different server.
    const audience = await tryAttack({ kind: 'audience' });
    expect(audience.grants[0]).toMatchObject({ sub: RELEASE_BOT, aud: ['https://elsewhere.example.com'] });
    expect(audience.exchanges).toEqual(['invalid_grant']);
    // The grant rewritten to name another agent: the platform's signature no longer matches.
    const admin = `${PLATFORM}/agents/admin-bot`;
    const forged = await tryAttack({ kind: 'forged', impersonate: { name: 'admin-bot', subject: admin } });
    expect(forged.grants.map((claims) => claims.sub)).toEqual([RELEASE_BOT, admin]);
    expect(forged.exchanges).toEqual(['invalid_grant']);
  });

  it('finds an authorization server that accepts workload grants, as the agent does', async () => {
    const challenge = await mcp.fetch(MCP);
    expect(challenge.status).toBe(401);
    const metadataUrl = /resource_metadata="([^"]+)"/.exec(challenge.headers.get('WWW-Authenticate')!)![1];
    const { authorization_servers } = (await (await mcp.fetch(metadataUrl)).json()) as {
      authorization_servers: string[];
    };
    const metadata = (await (
      await auth.fetch(`${authorization_servers[0]}/.well-known/oauth-authorization-server`)
    ).json()) as Record<string, string[]>;
    expect(metadata.grant_types_supported).toContain(JWT_BEARER);
    expect(metadata.authorization_grant_profiles_supported).toContain('urn:ietf:params:oauth:grant-profile:wag');
  });

  it('gets short-lived tokens with no refresh token', async () => {
    // From here on: a Worker's Cloudflare token presented directly as the grant, with no platform.
    const tokens = await accessToken();
    expect(tokens).toMatchObject({ token_type: 'bearer', expires_in: 300 });
    expect(tokens.refresh_token).toBeUndefined();
  });

  it('lets in only the Workers the policy names, and none of their Previews', async () => {
    for (const subject of ['worker:0000aaaa0000bbbb0000cccc0000dddd', `${AGENT}:preview:3f2a`]) {
      expect(await (await exchange(await workerToken(subject))).json()).toMatchObject({ error: 'invalid_grant' });
    }
  });

  it('refuses an identity token meant for another server, or used twice', async () => {
    const elsewhere = await exchange(await workerToken(AGENT, 'https://other.example.com'));
    expect(await elsewhere.json()).toMatchObject({ error: 'invalid_grant' });

    const once = await workerToken();
    expect((await exchange(once)).status).toBe(200);
    expect(await (await exchange(once)).json()).toMatchObject({ error: 'invalid_grant' });
  });

  it('answers a call with no usable params with a JSON-RPC error, not a crash', async () => {
    const { access_token } = await accessToken();
    for (const params of [null, 'whoami', 7]) {
      const response = await rpc(mcp, MCP, access_token, 'tools/call', params as unknown as Record<string, unknown>);
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ error: { code: -32602 } });
    }
  });

  it('stores a whole note or none of it', async () => {
    const { access_token } = await accessToken(AGENT, { scope: 'mcp:read mcp:write' });
    const tooLong = await callTool(mcp, MCP, access_token, 'write_note', { text: 'x'.repeat(2001) });
    // Refused, with the reason, rather than stored short and reported as stored.
    expect(tooLong.result).toMatchObject({ isError: true });
    expect(JSON.stringify(tooLong.result)).toContain('2,000');
    const fits = await callTool(mcp, MCP, access_token, 'write_note', { text: 'x'.repeat(2000) });
    expect(fits.result?.structuredContent).toMatchObject({ stored: true, text: 'x'.repeat(2000) });
    // The limit counts characters as the schema's `maxLength` does: an emoji is one, not two.
    const emoji = '😀'.repeat(1500);
    const withEmoji = await callTool(mcp, MCP, access_token, 'write_note', { text: emoji });
    expect(withEmoji.result?.structuredContent).toMatchObject({ stored: true, text: emoji });
  });

  it('lets only the Workers the policy names write', async () => {
    const reader = await accessToken(READER, { scope: 'mcp:read mcp:write' });
    expect(reader.scope).toBe('mcp:read');
    const refused = await rpc(mcp, MCP, reader.access_token, 'tools/call', { name: 'write_note', arguments: {} });
    expect(refused.status).toBe(403);
    expect(refused.headers.get('WWW-Authenticate')).toContain('insufficient_scope');
  });
});

describe("the agents' platform", () => {
  const ask = async (token: string | null, body: unknown = { audience: AUTH_ISSUER }) => {
    const response = await platform.fetch(`${PLATFORM}/grants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    return {
      status: response.status,
      body: (await response.json()) as { grant?: string; agent?: string; error?: string },
    };
  };

  it('signs a grant for a Worker that proves it is one the platform enrolled', async () => {
    const granted = await ask(await workerToken(AGENT, PLATFORM));
    expect(granted).toMatchObject({ status: 200, body: { agent: 'release-bot' } });
    // The authorization server accepts it, with no client and nothing registered for this agent.
    const exchanged = await exchange(granted.body.grant!);
    expect(exchanged.status).toBe(200);
    expect((await exchanged.json()) as TokenResponse).toMatchObject({ scope: 'mcp:read', expires_in: 300 });
  });

  it('names only the agents that Worker runs', async () => {
    const token = () => workerToken(AGENT, PLATFORM);
    expect(await ask(await token(), { audience: AUTH_ISSUER, agent: 'retired-bot' })).toMatchObject({ status: 200 });
    expect(await ask(await token(), { audience: AUTH_ISSUER, agent: 'admin-bot' })).toMatchObject({
      status: 403,
      body: { error: 'not_enrolled' },
    });
  });

  it('vouches for no Worker it did not enroll, and for no Preview of one it did', async () => {
    for (const subject of [`worker:${STRANGER_WORKER_ID}`, `${AGENT}:preview:3f2a`]) {
      expect(await ask(await workerToken(subject, PLATFORM))).toMatchObject({
        status: 403,
        body: { error: 'not_enrolled' },
      });
    }
  });

  it('takes only a Cloudflare token minted for it', async () => {
    expect(await ask(null)).toMatchObject({ status: 401, body: { error: 'invalid_token' } });
    // The enrolled Worker's token, but one it got for the authorization server.
    expect(await ask(await workerToken(AGENT, AUTH_ISSUER))).toMatchObject({ status: 401 });
    const [header, claims] = (await workerToken(AGENT, PLATFORM)).split('.');
    expect(await ask(`${header}.${claims}.${'A'.repeat(86)}`)).toMatchObject({ status: 401 });
  });

  it('gives the Worker a token that is no use at the authorization server', async () => {
    // The identity the Worker shows its platform is for the platform; only the grant gets a token.
    const response = await exchange(await workerToken(AGENT, PLATFORM));
    expect(await response.json()).toMatchObject({ error: 'invalid_grant' });
  });
});

describe('people through Access', () => {
  it('refuses /authorize when Access did not sign the person in', async () => {
    expect((await authorize({})).response.status).toBe(403);
    const forged = await accessJwt('mallory@example.com', forgerKey.privateKey);
    expect((await authorize({ 'Cf-Access-Jwt-Assertion': forged })).response.status).toBe(403);
  });

  it('asks the person before a client gets anything', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const { response } = await authorize(ada);
    expect(response.status).toBe(200);
    expect(response.headers.get('Location')).toBeNull();
    const { html } = await consentPage(response);
    // Who is signed in, where access would be sent, and what is asked for.
    expect(html).toContain('ada@example.com');
    expect(html).toContain('client.example');
    expect(html).toContain('value="mcp:read"');
  });

  it('gives a person who approves a token, and the MCP server sees who', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const { response, clientId, verifier } = await authorize(ada);
    const approved = await answerConsent(await consentPage(response), ada, { decision: 'approve' });
    expect(approved.status).toBe(302);
    const code = new URL(approved.headers.get('Location')!).searchParams.get('code')!;
    const tokens = await redeem(code, clientId, verifier);

    const whoami = await mcp.fetch(MCP, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
    expect(await whoami.json()).toEqual({
      principal: { type: 'person', email: 'ada@example.com' },
      scope: ['mcp:read'],
    });
  });

  it('gives the client only the scopes the person left ticked', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const { response, clientId, verifier } = await authorize(ada, 'mcp:read mcp:write');
    const page = await consentPage(response);
    expect(page.html).toContain('value="mcp:write"');
    const approved = await answerConsent(page, ada, { decision: 'approve', scope: ['mcp:read'] });
    const code = new URL(approved.headers.get('Location')!).searchParams.get('code')!;
    expect((await redeem(code, clientId, verifier)).scope).toBe('mcp:read');
  });

  it('offers only the scopes this server can grant', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const { response, clientId, verifier } = await authorize(ada, 'mcp:read offline_access');
    const page = await consentPage(response);
    expect(page.html).toContain('value="mcp:read"');
    expect(page.html).not.toContain('offline_access');
    // Approving the page as shown works, rather than failing on a scope it should not have offered.
    const approved = await answerConsent(page, ada, { decision: 'approve' });
    expect(approved.status).toBe(302);
    const code = new URL(approved.headers.get('Location')!).searchParams.get('code')!;
    expect((await redeem(code, clientId, verifier)).scope).toBe('mcp:read');
  });

  it('takes the answer only from the person the page was shown to', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const bob = { 'Cf-Access-Jwt-Assertion': await accessJwt('bob@example.com') };
    const page = await consentPage((await authorize(ada)).response);
    expect(page.html).toContain('ada@example.com');

    // The browser's Access session changed to another account after the page was shown.
    const switched = await answerConsent(page, bob, { decision: 'approve' });
    expect(switched.status).toBe(400);
    expect(switched.headers.get('Location')).toBeNull();
    // The person the page named can still answer it.
    expect((await answerConsent(page, ada, { decision: 'approve' })).status).toBe(302);
  });

  it('sends the client away with nothing when the person declines', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const { response } = await authorize(ada);
    const declined = await answerConsent(await consentPage(response), ada, { decision: 'deny' });
    expect(declined.status).toBe(302);
    const redirect = new URL(declined.headers.get('Location')!);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(REDIRECT_URI);
    expect(redirect.searchParams.get('error')).toBe('access_denied');
    expect(redirect.searchParams.get('state')).toBe('xyz');
    expect(redirect.searchParams.has('code')).toBe(false);
  });

  it('takes an answer only once, from the browser that was shown the page, with Access still in front', async () => {
    const ada = { 'Cf-Access-Jwt-Assertion': await accessJwt('ada@example.com') };
    const page = await consentPage((await authorize(ada)).response);

    // A form posted from elsewhere carries the handle but not this browser's cookie.
    const forged = await answerConsent(page, ada, { decision: 'approve', cookie: false });
    expect(forged.status).toBe(400);
    expect(forged.headers.get('Location')).toBeNull();
    // Access is checked on the answer too, not only on the page.
    expect((await answerConsent(page, {}, { decision: 'approve' })).status).toBe(403);

    expect((await answerConsent(page, ada, { decision: 'approve' })).status).toBe(302);
    expect((await answerConsent(page, ada, { decision: 'approve' })).status).toBe(400);
  });
});

describe('the Access bridge', () => {
  it('forwards the agent to the Access-protected server with its service token, naming the agent', async () => {
    const { access_token } = await accessToken(AGENT, { resource: BRIDGE });
    const { result } = await callTool(bridge, BRIDGE, access_token, 'whoami');
    expect(result?.structuredContent).toEqual({ caller: AGENT });
  });

  it('applies its per-agent rule before forwarding', async () => {
    const { access_token } = await accessToken(AGENT, { resource: BRIDGE });
    const { error } = await callTool(bridge, BRIDGE, access_token, 'delete_everything');
    expect(error).toEqual({ code: -32001, message: 'delete_everything is not allowed for this caller' });
  });

  it('refuses a token issued for another resource', async () => {
    const { access_token } = await accessToken(AGENT, { resource: MCP });
    expect((await rpc(bridge, BRIDGE, access_token, 'tools/list')).status).toBe(401);
  });

  it('takes no token that lacks the read scope', async () => {
    // A read-only Worker that asks only for write gets a token with no scopes at all.
    const { access_token, scope } = await accessToken(READER, { resource: BRIDGE, scope: 'mcp:write' });
    expect(scope).toBe('');
    const response = await rpc(bridge, BRIDGE, access_token, 'tools/list');
    expect(response.status).toBe(403);
    expect(response.headers.get('WWW-Authenticate')).toContain('insufficient_scope');
  });

  it('lets a caller no rule covers call nothing', async () => {
    const { access_token } = await accessToken(READER, { resource: BRIDGE });
    const { error } = await callTool(bridge, BRIDGE, access_token, 'whoami');
    expect(error).toEqual({ code: -32001, message: 'whoami is not allowed for this caller' });
  });

  it('refuses what its rule cannot see: a batch, or a method that is not a tool call', async () => {
    const { access_token } = await accessToken(AGENT, { resource: BRIDGE });
    const post = async (body: unknown) =>
      (
        (await (
          await bridge.fetch(BRIDGE, {
            method: 'POST',
            headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
            body: typeof body === 'string' ? body : JSON.stringify(body),
          })
        ).json()) as { error?: { code: number; message: string } }
      ).error;
    const forbidden = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'delete_everything' } };

    // A batch would carry the call past a rule that reads one message.
    expect(await post([forbidden])).toEqual({
      code: -32600,
      message: 'The bridge takes one JSON-RPC message per request',
    });
    // The upstream would run the last `method` it reads; so does the bridge, and it forwards what it read.
    const twice =
      '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"delete_everything"}}';
    expect((await post(twice))?.code).toBe(-32001);
    expect(await post({ jsonrpc: '2.0', id: 1, method: 'resources/read', params: { uri: 'x' } })).toEqual({
      code: -32601,
      message: 'resources/read is not available through this bridge',
    });
    expect((await post('not json'))?.code).toBe(-32700);
  });

  it("keeps Access's session cookie to itself", async () => {
    const { access_token } = await accessToken(AGENT, { resource: BRIDGE });
    const response = await rpc(bridge, BRIDGE, access_token, 'tools/list');
    expect(response.status).toBe(200);
    // The upstream set one, as Access does for a valid service token. With it, a caller could go around the bridge.
    expect(response.headers.get('Set-Cookie')).toBeNull();
    expect(response.headers.get('Content-Type')).toContain('application/json');
  });
});

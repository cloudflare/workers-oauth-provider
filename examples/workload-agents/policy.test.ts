import { describe, expect, it } from 'vitest';
import { allowedTools, checkMessage, type ToolRule } from './access-bridge/rules';
import { levelFor, workloadAuthorizationGrant, type PolicyEnv, type Principal } from './auth-server/policy';

// The example's policy on its own: which agents get in, and what each may do. The e2e test has one
// issuer; these cover what needs several.

const ACCOUNT = '0123456789abcdef0123456789abcdef';
const CLOUDFLARE = `https://oidc.cloudflare.com/accounts/${ACCOUNT}`;
const PLATFORM = 'https://platform.example.com';
const MANAGED_AGENTS = 'https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv';
const WORKER = 'worker:7c1e0b3a9f2d4e6b8a1c3e5f7a9b1d3f';

const env: PolicyEnv = {
  CLOUDFLARE_ACCOUNT_ID: ACCOUNT,
  CLOUDFLARE_WORKER_SUBJECTS: WORKER,
  PLATFORM_ISSUERS: PLATFORM,
  MANAGED_AGENTS_ISSUERS: MANAGED_AGENTS,
  WRITER_AGENTS: [{ issuer: CLOUDFLARE, subject: WORKER }],
  BLOCKED_AGENTS: [{ issuer: PLATFORM, subject: 'retired-bot' }],
};

/** What the policy decides for one agent asking for everything. */
function decide(issuer: string, subject: string, claims: Record<string, unknown> = {}, policy: PolicyEnv = env) {
  const iat = Math.floor(Date.now() / 1000);
  return workloadAuthorizationGrant.mapClaims({
    agent: { issuer, subject, userId: 'wag-test' },
    registration: { issuer },
    claims: { iss: issuer, sub: subject, aud: 'https://auth.example.com', iat, exp: iat + 60, jti: 'jti', ...claims },
    resource: 'https://mcp.example.com/mcp',
    requestedScope: ['mcp:read', 'mcp:write'],
    request: new Request('https://auth.example.com/oauth/token', { method: 'POST' }),
    env: policy,
  });
}

describe('what each agent may do', () => {
  it('lets the Worker the policy names write', async () => {
    expect((await decide(CLOUDFLARE, WORKER))?.scope).toEqual(['mcp:read', 'mcp:write']);
  });

  it('does not give another issuer’s agent what a same-named agent was given', async () => {
    // The platform is trusted to name its own agents, not to borrow the Worker's rights by reusing its subject.
    expect((await decide(PLATFORM, WORKER))?.scope).toEqual(['mcp:read']);
    expect(await levelFor(env, { issuer: PLATFORM, subject: WORKER })).toEqual({ level: 'read', overridden: false });
  });

  it('blocks an agent only under the issuer the policy names', async () => {
    expect(await decide(PLATFORM, 'retired-bot')).toBeNull();
    expect((await decide(MANAGED_AGENTS, 'retired-bot'))?.scope).toEqual(['mcp:read']);
  });
});

describe('Claude Managed Agents workspaces', () => {
  const restricted: PolicyEnv = { ...env, MANAGED_AGENTS_WORKSPACE: 'wrkspc_ours' };

  it('lets in the workspace the policy names', async () => {
    expect(await decide(MANAGED_AGENTS, 'agent_1', { workspace: 'wrkspc_ours' }, restricted)).not.toBeNull();
  });

  it('refuses another workspace, however the grant describes itself', async () => {
    for (const claims of [
      { workspace: 'wrkspc_theirs', platform: 'managed_agents' },
      { workspace: 'wrkspc_theirs', platform: 'something_else' },
      { workspace: 'wrkspc_theirs' },
      {},
    ]) {
      expect(await decide(MANAGED_AGENTS, 'agent_1', claims, restricted)).toBeNull();
    }
  });

  it('leaves other issuers’ agents alone', async () => {
    expect(await decide(CLOUDFLARE, WORKER, {}, restricted)).not.toBeNull();
  });
});

describe('trusted issuers', () => {
  const request = new Request('https://auth.example.com/oauth/token', { method: 'POST' });

  it('accepts both algorithms Cloudflare’s issuer says it signs with', async () => {
    const [registration] = (await workloadAuthorizationGrant.trustedIssuers({ iss: CLOUDFLARE, env, request })) ?? [];
    expect(registration).toMatchObject({
      issuer: CLOUDFLARE,
      algorithms: ['ES256', 'RS256'],
      typ: ['JWT', 'oauth-wag+jwt'],
    });
  });

  it('trusts no other account’s issuer', async () => {
    const other = 'https://oidc.cloudflare.com/accounts/ffffffffffffffffffffffffffffffff';
    expect(await workloadAuthorizationGrant.trustedIssuers({ iss: other, env, request })).toEqual([]);
  });
});

describe('the Access bridge’s rules', () => {
  const agent = (issuer: string, subject: string): Principal => ({
    type: 'agent',
    issuer,
    subject,
    name: null,
    platform: null,
  });
  const rules: ToolRule[] = [
    { issuer: CLOUDFLARE, subject: WORKER, tools: ['search', 'update'] },
    { email: 'ada@example.com', tools: ['search'] },
    { tools: ['whoami'] },
  ];

  it('gives a caller its own rule, and everyone else the rule that names nobody', () => {
    expect(allowedTools(rules, agent(CLOUDFLARE, WORKER))).toEqual(['search', 'update']);
    expect(allowedTools(rules, { type: 'person', email: 'ada@example.com' })).toEqual(['search']);
    expect(allowedTools(rules, { type: 'person', email: 'bob@example.com' })).toEqual(['whoami']);
    expect(allowedTools(rules.slice(0, 2), { type: 'person', email: 'bob@example.com' })).toEqual([]);
  });

  it('does not match an agent by subject alone, or an agent whose subject is someone’s email', () => {
    expect(allowedTools(rules, agent(PLATFORM, WORKER))).toEqual(['whoami']);
    expect(allowedTools(rules, agent(PLATFORM, 'ada@example.com'))).toEqual(['whoami']);
  });

  it('forwards only what it checked', () => {
    const call = (name: string) => JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name } });
    expect(checkMessage(call('whoami'), ['whoami'])).toEqual({ ok: true, body: call('whoami'), tool: 'whoami' });
    expect(checkMessage(call('update'), ['whoami'])).toMatchObject({ ok: false, id: 7, code: -32001 });
    expect(checkMessage(`[${call('whoami')}]`, ['whoami'])).toMatchObject({ ok: false, code: -32600 });
    expect(checkMessage('null', ['whoami'])).toMatchObject({ ok: false, code: -32600 });
    expect(checkMessage('{"jsonrpc":"2.0","id":1,"method":"prompts/get"}', ['whoami'])).toMatchObject({
      ok: false,
      code: -32601,
    });
    for (const method of ['initialize', 'ping', 'tools/list', 'notifications/initialized']) {
      expect(checkMessage(JSON.stringify({ jsonrpc: '2.0', id: 1, method }), [])).toMatchObject({
        ok: true,
        tool: null,
      });
    }
  });
});

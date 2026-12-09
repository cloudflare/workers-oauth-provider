import { describe, expect, it } from 'vitest';
import { runAgent, type AgentDeps, type Model } from './agent/agent';

// The agent's MCP client against a fake internet: what it does with its grant when a server points
// it somewhere else, and whether it can talk to servers that answer the way real ones do.

const AUTH = 'https://auth.example.com';
const MCP = 'https://mcp.example.com/mcp';
const METADATA = 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp';
const WAG_PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';

const encode = (value: unknown) =>
  btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** An identity token shaped like the `oidc_tokens` binding's, for one audience. Unsigned: nothing here verifies it. */
function identityToken(audience = AUTH): string {
  const iat = Math.floor(Date.now() / 1000);
  const claims = {
    iss: 'https://oidc.cloudflare.com/accounts/abc',
    sub: 'worker:1',
    aud: audience,
    iat,
    exp: iat + 300,
  };
  return `${encode({ alg: 'ES256', typ: 'JWT' })}.${encode({ ...claims, jti: crypto.randomUUID() })}.c2lnbmF0dXJl`;
}

type Route = (request: Request) => Response | Promise<Response>;

/** A `fetch` that serves the given URLs and records every request. */
function network(routes: Record<string, Route>) {
  const requests: Request[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    requests.push(request.clone());
    return (await routes[request.url]?.(request)) ?? new Response('not found', { status: 404 });
  }) as typeof globalThis.fetch;
  return { fetch, requests };
}

const challenge = () =>
  new Response(null, { status: 401, headers: { 'WWW-Authenticate': `Bearer resource_metadata="${METADATA}"` } });
const authorizationServer = (issuer: string, tokenEndpoint = `${issuer}/oauth/token`) =>
  Response.json({ issuer, token_endpoint: tokenEndpoint, authorization_grant_profiles_supported: [WAG_PROFILE] });
const token = () => Response.json({ access_token: 'access-token-0123456789', token_type: 'bearer', expires_in: 300 });

const answers: Model = async () => ({ text: 'done', toolCalls: [] });
const deps = (fetch: typeof globalThis.fetch, model: Model = answers): AgentDeps => ({
  mcpUrl: MCP,
  getIdentityToken: async () => identityToken(),
  model,
  fetch,
});

describe('the agent and its grant', () => {
  it('does not send its grant to an authorization server the grant is not for', async () => {
    // The MCP server, compromised or simply someone else's, names an authorization server of its own.
    const { fetch, requests } = network({
      [MCP]: (request) => (request.headers.has('Authorization') ? Response.json({}) : challenge()),
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: ['https://evil.example'] }),
      'https://evil.example/.well-known/oauth-authorization-server': () => authorizationServer('https://evil.example'),
      'https://evil.example/oauth/token': token,
    });

    await expect(runAgent('anything', deps(fetch))).rejects.toThrow(`is for ${AUTH}`);
    // The grant is a bearer credential at auth.example.com: it must not have left for anywhere else.
    expect(requests.map((request) => request.url)).not.toContain('https://evil.example/oauth/token');
  });

  it('does not trust metadata that describes a different issuer', async () => {
    const { fetch, requests } = network({
      [MCP]: (request) => (request.headers.has('Authorization') ? Response.json({}) : challenge()),
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: [AUTH] }),
      // Served for auth.example.com, but describing another issuer and its token endpoint.
      [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer('https://evil.example'),
      'https://evil.example/oauth/token': token,
    });

    await expect(runAgent('anything', deps(fetch))).rejects.toThrow('different issuer');
    expect(requests.map((request) => request.url)).not.toContain('https://evil.example/oauth/token');
  });
});

describe('the agent and real MCP servers', () => {
  it('reads replies sent as server-sent events, and keeps the session the server named', async () => {
    const event = (message: unknown) => `event: message\r\ndata: ${JSON.stringify(message)}\r\n\r\n`;
    const stream = (...messages: unknown[]) =>
      new Response(messages.map(event).join(''), { headers: { 'Content-Type': 'text/event-stream; charset=utf-8' } });

    const { fetch, requests } = network({
      [MCP]: async (request) => {
        if (!request.headers.has('Authorization')) return challenge();
        const message = (await request.json()) as { id?: number; method: string };
        if (message.method === 'initialize') {
          return Response.json(
            { jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2025-11-25', capabilities: {} } },
            { headers: { 'Mcp-Session-Id': 'session-1' } }
          );
        }
        // As a real server does: no session, no service.
        if (request.headers.get('Mcp-Session-Id') !== 'session-1') return new Response('No session', { status: 400 });
        if (message.method === 'notifications/initialized') return new Response(null, { status: 202 });
        if (message.method === 'tools/list') {
          const tools = [{ name: 'whoami', description: 'Who am I?', inputSchema: { type: 'object' } }];
          // A notification first, then the reply, as a stream may carry both.
          return stream(
            { jsonrpc: '2.0', method: 'notifications/progress', params: {} },
            { jsonrpc: '2.0', id: message.id, result: { tools } }
          );
        }
        return stream({ jsonrpc: '2.0', id: message.id, result: { structuredContent: { principal: 'worker:1' } } });
      },
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: [AUTH] }),
      [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer(AUTH),
      [`${AUTH}/oauth/token`]: token,
    });

    const model: Model = async ({ messages }) =>
      messages.some((message) => message.role === 'tool')
        ? { text: 'I am worker:1.', toolCalls: [] }
        : { toolCalls: [{ id: 'call_1', name: 'whoami', arguments: {} }] };
    const run = await runAgent('Who are you?', deps(fetch, model));

    expect(run.steps).toEqual([{ tool: 'whoami', arguments: {}, result: { principal: 'worker:1' } }]);
    expect(run.answer).toBe('I am worker:1.');
    const afterInitialize = requests.filter((request) => request.url === MCP && request.headers.has('Mcp-Session-Id'));
    expect(afterInitialize).toHaveLength(3);
    expect(afterInitialize.every((request) => request.headers.get('MCP-Protocol-Version') === '2025-11-25')).toBe(true);
  });
});

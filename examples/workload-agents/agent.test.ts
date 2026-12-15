import { describe, expect, it } from 'vitest';
import { runAgent, type AgentDeps, type ChatMessage, type Model, type TraceEvent } from './agent/agent';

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

describe('the agent and what an MCP server tells it', () => {
  const mcp: Route = (request) => (request.headers.has('Authorization') ? Response.json({}) : challenge());
  const urls = (requests: Request[]) => requests.map((request) => request.url);

  it('asks for a token only for the resource it is calling', async () => {
    // The server names another resource of the same authorization server, to be handed that one's token.
    const { fetch, requests } = network({
      [MCP]: mcp,
      [METADATA]: () => Response.json({ resource: 'https://other.example.com/mcp', authorization_servers: [AUTH] }),
      [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer(AUTH),
      [`${AUTH}/oauth/token`]: token,
    });

    await expect(runAgent('anything', deps(fetch))).rejects.toThrow('different resource');
    expect(urls(requests)).not.toContain(`${AUTH}/oauth/token`);
  });

  it('takes a resource that covers the endpoint it is calling, and no sibling of it', async () => {
    // The server's resource is /mcp; the agent is pointed at an endpoint beneath it.
    const endpoint = `${MCP}/tools`;
    const serve = (resource: string) =>
      network({
        [endpoint]: (request) =>
          request.headers.has('Authorization')
            ? Response.json({ jsonrpc: '2.0', id: 1, result: { tools: [] } })
            : challenge(),
        [METADATA]: () => Response.json({ resource, authorization_servers: [AUTH] }),
        [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer(AUTH),
        [`${AUTH}/oauth/token`]: token,
      });

    const covered = serve(MCP);
    await expect(runAgent('anything', { ...deps(covered.fetch), mcpUrl: endpoint })).resolves.toMatchObject({
      answer: 'done',
    });
    // The token is asked for under the server's own identifier, not the endpoint's URL.
    const exchange = covered.requests.find((request) => request.url === `${AUTH}/oauth/token`)!;
    expect(new URLSearchParams(await exchange.text()).get('resource')).toBe(MCP);

    for (const other of ['https://mcp.example.com/mcp-admin', 'https://mcp.example.com/mc', `${endpoint}/deeper`]) {
      const { fetch, requests } = serve(other);
      await expect(runAgent('anything', { ...deps(fetch), mcpUrl: endpoint })).rejects.toThrow('different resource');
      expect(urls(requests)).not.toContain(`${AUTH}/oauth/token`);
    }
  });

  it('fetches resource metadata only from the MCP server itself', async () => {
    const elsewhere = 'https://internal.example.net/.well-known/oauth-protected-resource';
    const { fetch, requests } = network({
      [MCP]: () =>
        new Response(null, { status: 401, headers: { 'WWW-Authenticate': `Bearer resource_metadata="${elsewhere}"` } }),
      [elsewhere]: () => Response.json({ resource: MCP, authorization_servers: [AUTH] }),
    });

    await expect(runAgent('anything', deps(fetch))).rejects.toThrow('another host');
    expect(urls(requests)).toEqual([MCP]);
  });

  it('finds resource metadata at the well-known paths when the challenge names none', async () => {
    const bare = () => new Response(null, { status: 401, headers: { 'WWW-Authenticate': 'Bearer realm="mcp"' } });
    const { fetch, requests } = network({
      [MCP]: (request) =>
        request.headers.has('Authorization') ? Response.json({ jsonrpc: '2.0', id: 1, result: { tools: [] } }) : bare(),
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: [AUTH] }),
      [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer(AUTH),
      [`${AUTH}/oauth/token`]: token,
    });

    await expect(runAgent('anything', deps(fetch))).resolves.toMatchObject({ answer: 'done' });
    expect(urls(requests)).toContain(METADATA);
  });

  it('builds the metadata address of an authorization server whose issuer has a path', async () => {
    const issuer = `${AUTH}/tenant`;
    const { fetch, requests } = network({
      [MCP]: (request) =>
        request.headers.has('Authorization')
          ? Response.json({ jsonrpc: '2.0', id: 1, result: { tools: [] } })
          : challenge(),
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: [issuer] }),
      // RFC 8414: the well-known segment goes between the host and the issuer's path.
      [`${AUTH}/.well-known/oauth-authorization-server/tenant`]: () => authorizationServer(issuer, `${issuer}/token`),
      [`${issuer}/token`]: token,
    });

    const agent = { ...deps(fetch), getIdentityToken: async () => identityToken(issuer) };
    await expect(runAgent('anything', agent)).resolves.toMatchObject({ answer: 'done' });
    expect(urls(requests)).toContain(`${issuer}/token`);
  });

  it('tells the model when a tool says it failed', async () => {
    const seen: ChatMessage[][] = [];
    const { fetch } = network({
      [MCP]: async (request) => {
        if (!request.headers.has('Authorization')) return challenge();
        const message = (await request.json()) as { id?: number; method: string };
        if (message.method === 'tools/list') {
          const tools = [{ name: 'write_note', description: 'Stores a note.', inputSchema: { type: 'object' } }];
          return Response.json({ jsonrpc: '2.0', id: message.id, result: { tools } });
        }
        if (message.method === 'tools/call') {
          // A tool's own failure is a normal result with `isError`, not a JSON-RPC error.
          const result = {
            isError: true,
            content: [{ type: 'text', text: 'disk full' }],
            structuredContent: { tried: 'hi' },
          };
          return Response.json({ jsonrpc: '2.0', id: message.id, result });
        }
        return message.id === undefined
          ? new Response(null, { status: 202 })
          : Response.json({ jsonrpc: '2.0', id: message.id, result: {} });
      },
      [METADATA]: () => Response.json({ resource: MCP, authorization_servers: [AUTH] }),
      [`${AUTH}/.well-known/oauth-authorization-server`]: () => authorizationServer(AUTH),
      [`${AUTH}/oauth/token`]: token,
    });
    const model: Model = async ({ messages }) => {
      seen.push(messages);
      return messages.some((message) => message.role === 'tool')
        ? { text: 'the note was not stored', toolCalls: [] }
        : { toolCalls: [{ id: 'call_1', name: 'write_note', arguments: { text: 'hi' } }] };
    };
    const events: TraceEvent[] = [];
    const run = await runAgent('Leave a note', { ...deps(fetch, model), trace: (event) => events.push(event) });

    expect(run.steps[0].result).toEqual({ error: 'disk full', details: { tried: 'hi' } });
    const toolMessage = seen[1].find((message) => message.role === 'tool');
    expect(JSON.parse(String(toolMessage?.content))).toMatchObject({ error: 'disk full' });
    expect(events.find((event) => event.kind === 'tool')).toMatchObject({ ok: false, title: 'write_note failed' });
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

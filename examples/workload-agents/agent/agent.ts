/**
 * The agent: a tool-calling loop over one MCP server, authenticated as the agent itself.
 *
 * The agent never holds a long-lived credential. Each time it needs access it asks its platform for
 * a short-lived grant naming it ([`platform.ts`](platform.ts): on Cloudflare, the Worker proves
 * itself to the platform with its `oidc_tokens` token), finds the MCP server's authorization server
 * the way any MCP client does, and trades the grant there for an access token with the JWT bearer
 * grant. A grant is a bearer credential at the authorization
 * server it names, so the agent sends it only there, whatever the MCP server points it at.
 *
 * Every step is reported as it happens through `trace`: `/run` returns the steps, and a page can show them live.
 */

/** A tool the model can call, as the MCP server describes it. */
export interface ToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

/** A tool call the model asked for. */
export interface ToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

/** A Chat Completions message. */
export type ChatMessage =
  | { role: 'system' | 'user'; content: string }
  | {
      role: 'assistant';
      content: string | null;
      tool_calls?: Array<{ id: string; type: 'function'; function: { name: string; arguments: string } }>;
    }
  | { role: 'tool'; tool_call_id: string; content: string };

/** One model turn: the reply text, and any tool calls. */
export type Model = (input: { messages: ChatMessage[]; tools: ToolSpec[] }) => Promise<{
  text?: string;
  toolCalls: ToolCall[];
}>;

/**
 * One step, as it happens. `concepts` are the Workload Authorization Grant ideas the step shows:
 * 1 the platform vouches, 2 one identity per agent, 3 the grant, 4 trust once, 5 the exchange,
 * 6 the owner's policy, 7 every call named.
 */
export interface TraceEvent {
  kind: 'discovery' | 'identity' | 'grant' | 'exchange' | 'model' | 'tool' | 'answer' | 'note';
  title: string;
  ok: boolean;
  concepts?: number[];
  detail?: unknown;
}

/** Where grants come from. Given `trace`, it reports the steps it took to get one. */
export type IdentitySource = (trace?: (event: TraceEvent) => void) => Promise<string>;

/** What the agent needs from its environment. */
export interface AgentDeps {
  /** The MCP server to work with. */
  mcpUrl: string;
  /** A fresh grant naming this agent, for the authorization server. May report how it got it. */
  getIdentityToken: IdentitySource;
  /** The language model. */
  model: Model;
  /** `fetch`, replaceable so tests can route hostnames to Service Bindings. */
  fetch: typeof fetch;
  /** Called with each step as it happens. */
  trace?: (event: TraceEvent) => void;
  /** The model's name, for the trace. */
  modelName?: string;
}

/** What the agent did, step by step, and what it concluded. */
export interface AgentRun {
  answer: string;
  steps: Array<{ tool: string; arguments: Record<string, unknown>; result: unknown }>;
}

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const WAG_PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';
const MAX_STEPS = 6;

const SYSTEM_PROMPT =
  'You are an agent running on Cloudflare Workers with tools from an MCP server. ' +
  'Use the tools to do the task, then answer in one or two sentences saying what you did. ' +
  'If a tool is refused, say so plainly.';

/** Run one task to completion. */
export async function runAgent(task: string, deps: AgentDeps): Promise<AgentRun> {
  const mcp = new McpClient(deps);
  await mcp.initialize();
  const tools = await mcp.listTools();

  const messages: ChatMessage[] = [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: task },
  ];
  const steps: AgentRun['steps'] = [];

  for (let turn = 0; turn < MAX_STEPS; turn++) {
    const reply = await deps.model({ messages, tools });
    if (reply.toolCalls.length === 0) {
      const answer = reply.text ?? '';
      deps.trace?.({ kind: 'answer', title: 'The agent answered', ok: true, detail: { answer } });
      return { answer, steps };
    }
    deps.trace?.({
      kind: 'model',
      title: `${deps.modelName ? 'Workers AI' : 'The model'} chose ${reply.toolCalls.map((c) => c.name).join(', ')}`,
      ok: true,
      detail: {
        model: deps.modelName,
        toolCalls: reply.toolCalls.map(({ name, arguments: a }) => ({ name, arguments: a })),
      },
    });

    messages.push({
      role: 'assistant',
      content: reply.text ?? null,
      tool_calls: reply.toolCalls.map((call) => ({
        id: call.id,
        type: 'function',
        function: { name: call.name, arguments: JSON.stringify(call.arguments) },
      })),
    });
    for (const call of reply.toolCalls) {
      const result = await mcp.callTool(call.name, call.arguments);
      steps.push({ tool: call.name, arguments: call.arguments, result });
      messages.push({ role: 'tool', tool_call_id: call.id, content: JSON.stringify(result) });
    }
  }
  return { answer: 'Stopped after too many steps.', steps };
}

/** Ways to try to break in, each of which the authorization server must refuse. */
export type AttackKind = 'replay' | 'audience' | 'forged';

/**
 * Try one attack and report what happened:
 * - `replay`: exchange a genuine grant, then present the same grant again.
 * - `audience`: present a genuine grant the platform signed for a different server.
 * - `forged`: take a genuine grant and change who it names, keeping the platform's signature. It
 *   names `impersonate` if given, such as an agent allowed more than this one.
 */
export async function attack(
  kind: AttackKind,
  deps: AgentDeps & {
    getForeignAudienceToken?: IdentitySource;
    impersonate?: { name: string; subject: string };
  }
): Promise<void> {
  const mcp = new McpClient(deps);
  await mcp.discover();
  if (kind === 'replay') {
    const grant = await mcp.grant();
    await mcp.exchange(grant);
    await mcp.exchange(grant, 'Presented the same grant again', [3]);
  } else if (kind === 'audience') {
    if (!deps.getForeignAudienceToken) throw new Error('No identity for another server is configured');
    const grant = await mcp.grant(deps.getForeignAudienceToken, 'The platform signed a grant for a different server');
    // The agent itself never sends a grant anywhere but its audience; whoever stole one would.
    await mcp.exchange(grant, 'Presented it here', [3], { evenIfForAnotherServer: true });
  } else {
    const genuine = await mcp.grant();
    const [header, claims, signature] = genuine.split('.');
    const decoded = decodeJwtPart(claims) as Record<string, unknown>;
    const target = deps.impersonate ?? {
      name: 'admin-bot',
      subject: String(decoded.sub).replace(/[^/:]+$/, 'admin-bot'),
    };
    const pretend = { ...decoded, sub: target.subject };
    const forged = `${header}.${encodeJwtPart(pretend)}.${signature}`;
    deps.trace?.({
      kind: 'grant',
      title: `Rewrote the grant to name ${target.name}, keeping the signature`,
      ok: false,
      concepts: [1],
      detail: { header: decodeJwtPart(header), claims: pretend },
    });
    await mcp.exchange(forged, 'Presented the forged grant', [1]);
  }
}

/** A minimal MCP client over Streamable HTTP that authenticates as the agent itself. */
class McpClient {
  #access: { token: string; expiresAt: number } | undefined;
  #server: { resource: string; issuer: string; tokenEndpoint: string } | undefined;
  /** The session and protocol version the server named at `initialize`, sent with every later request. */
  #session: string | undefined;
  #protocolVersion: string | undefined;
  #id = 0;

  constructor(private readonly deps: AgentDeps) {}

  async initialize(): Promise<void> {
    const result = (await this.#rpc('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'workers-ai-agent', version: '1.0.0' },
    })) as { protocolVersion?: string } | undefined;
    this.#protocolVersion = result?.protocolVersion;
    await this.#send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  }

  async listTools(): Promise<ToolSpec[]> {
    const { tools } = (await this.#rpc('tools/list', {})) as { tools: ToolSpec[] };
    return tools;
  }

  /** Call a tool. A refusal comes back as the result, so the model can see it and adapt. */
  async callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    try {
      const result = (await this.#rpc('tools/call', { name, arguments: args })) as {
        isError?: boolean;
        structuredContent?: unknown;
        content?: Array<{ text?: string }>;
      };
      const text = result.content?.map((part) => part.text).join('\n');
      if (result.isError) {
        // The tool ran and says it failed: a normal result, not a JSON-RPC error. The model has to be told.
        const failure = {
          error: text || 'The tool reported an error',
          ...(result.structuredContent !== undefined ? { details: result.structuredContent } : {}),
        };
        this.deps.trace?.({
          kind: 'tool',
          title: `${name} failed`,
          ok: false,
          detail: { name, arguments: args, ...failure },
        });
        return failure;
      }
      const value = result.structuredContent ?? text;
      this.deps.trace?.({
        kind: 'tool',
        title: `Called ${name}`,
        ok: true,
        concepts: [7],
        detail: { name, arguments: args, result: value },
      });
      return value;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.deps.trace?.({
        kind: 'tool',
        title: `${name} was refused`,
        ok: false,
        concepts: [6],
        detail: { name, arguments: args, error: message },
      });
      return { error: message };
    }
  }

  /**
   * Find the authorization server the way any MCP client does: from the MCP server's 401.
   *
   * Everything the MCP server says here is unverified, so each step is held to what the agent
   * already knows: metadata comes from the server's own host, names the URL the agent is calling,
   * and describes the issuer it was fetched for.
   */
  async discover(): Promise<{ resource: string; issuer: string; tokenEndpoint: string }> {
    if (this.#server) return this.#server;
    const challenge = await this.deps.fetch(this.deps.mcpUrl, { method: 'POST' });
    const header = challenge.headers.get('WWW-Authenticate') ?? '';
    const resource = await this.#resourceMetadata(/resource_metadata="([^"]+)"/.exec(header)?.[1]);

    const issuer = resource.authorization_servers[0];
    const server = (await (await this.deps.fetch(authorizationServerMetadataUrl(issuer))).json()) as {
      issuer?: string;
      token_endpoint: string;
      grant_types_supported?: string[];
      authorization_grant_profiles_supported?: string[];
    };
    const accepts = !!server.authorization_grant_profiles_supported?.includes(WAG_PROFILE);
    this.deps.trace?.({
      kind: 'discovery',
      title: accepts
        ? 'Found an authorization server that accepts workload grants'
        : 'The authorization server does not accept workload grants',
      ok: accepts,
      detail: {
        challenge: `${challenge.status} · ${header}`,
        authorization_servers: resource.authorization_servers,
        grant_types_supported: server.grant_types_supported,
        authorization_grant_profiles_supported: server.authorization_grant_profiles_supported,
      },
    });
    if (!accepts) throw new Error(`${issuer} does not accept workload grants`);
    // RFC 8414 §3.3: metadata must describe the issuer it was fetched for, or its endpoints are not that issuer's.
    if (server.issuer !== issuer) throw new Error(`${issuer} published metadata for a different issuer`);
    if (!isHttps(server.token_endpoint)) throw new Error(`${issuer} has no https token endpoint`);
    this.#server = { resource: resource.resource, issuer, tokenEndpoint: server.token_endpoint };
    return this.#server;
  }

  /**
   * The MCP server's protected resource metadata (RFC 9728): from the URL its challenge names, or
   * else from the well-known paths, the one for this endpoint first.
   *
   * The URL is fetched only on the MCP server's own host, so a server cannot send the agent to
   * fetch somewhere else. And the metadata must name the resource the agent is calling (RFC 9728
   * §3.3): otherwise a server could name another resource of the same authorization server and be
   * handed a token meant for that one. A resource may cover a whole path, so metadata the
   * challenge names is accepted when its resource is the endpoint or a parent of it; metadata
   * found at a well-known path has to carry the identifier that path was built from.
   */
  async #resourceMetadata(
    fromChallenge: string | undefined
  ): Promise<{ resource: string; authorization_servers: string[] }> {
    const mcp = new URL(this.deps.mcpUrl);
    const path = mcp.pathname.replace(/\/+$/, '');
    const wellKnown = `${mcp.origin}/.well-known/oauth-protected-resource`;
    // Each place to look, and which resource identifiers metadata found there may carry.
    const places: Array<{ url: string; names: (resource: string) => boolean }> = fromChallenge
      ? [{ url: fromChallenge, names: (resource) => covers(resource, mcp) }]
      : [
          ...(path ? [{ url: `${wellKnown}${path}`, names: (resource: string) => sameUrl(resource, mcp.href) }] : []),
          { url: wellKnown, names: (resource) => sameUrl(resource, mcp.origin) },
        ];

    for (const place of places) {
      if (!isHttps(place.url) || new URL(place.url).origin !== mcp.origin) {
        throw new Error('The MCP server pointed at metadata on another host');
      }
      const response = await this.deps.fetch(place.url);
      if (!response.ok) continue;
      const metadata = (await response.json()) as { resource?: unknown; authorization_servers?: unknown };
      const servers = metadata.authorization_servers;
      if (typeof metadata.resource !== 'string' || !place.names(metadata.resource)) {
        throw new Error('The MCP server published metadata for a different resource');
      }
      if (!Array.isArray(servers) || !isHttps(servers[0])) {
        throw new Error('The MCP server named no https authorization server');
      }
      return { resource: metadata.resource, authorization_servers: servers as string[] };
    }
    throw new Error('The MCP server did not say where its authorization server is');
  }

  /** Ask the platform for a grant naming this agent. */
  async grant(get = this.deps.getIdentityToken, title = 'The platform vouched for the agent'): Promise<string> {
    const grant = await get(this.deps.trace);
    const [header, claims] = grant.split('.');
    this.deps.trace?.({
      kind: 'grant',
      title,
      ok: true,
      concepts: [1, 2, 3],
      detail: { header: decodeJwtPart(header), claims: decodeJwtPart(claims) },
    });
    return grant;
  }

  /**
   * Trade a grant for an access token. Reports, rather than throws, a refusal.
   *
   * The grant goes only to the authorization server it names. The MCP server chose which
   * authorization server the agent found, and one that is compromised, or simply someone else's,
   * could name its own: a grant posted there could then be spent at the real one, as this agent.
   */
  async exchange(
    grant: string,
    title?: string,
    refusedBy: number[] = [6],
    options: { evenIfForAnotherServer?: boolean } = {}
  ): Promise<{ token: string; expiresIn: number } | null> {
    const server = await this.discover();
    const audiences = grantAudiences(grant);
    if (!options.evenIfForAnotherServer && !audiences.includes(server.issuer)) {
      this.deps.trace?.({
        kind: 'exchange',
        title: 'Kept the grant: the MCP server named an authorization server it is not for',
        ok: false,
        concepts: [3],
        detail: { grantIsFor: audiences, authorizationServer: server.issuer },
      });
      throw new Error(`The grant is for ${audiences.join(', ') || 'no audience'}, not ${server.issuer}`);
    }
    const params = { grant_type: JWT_BEARER, resource: server.resource, scope: 'mcp:read mcp:write' };
    const response = await this.deps.fetch(server.tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ...params, assertion: grant }),
    });
    const body = (await response.json()) as Record<string, unknown>;
    const request = { POST: server.tokenEndpoint, ...params, assertion: '(the grant above)' };
    if (typeof body.access_token !== 'string') {
      this.deps.trace?.({
        kind: 'exchange',
        title: title ? `${title}: refused` : 'The authorization server refused the grant',
        ok: false,
        concepts: refusedBy,
        detail: { request, status: response.status, response: body },
      });
      return null;
    }
    const { access_token, ...rest } = body;
    this.deps.trace?.({
      kind: 'exchange',
      title: title ?? `Traded the grant for a token valid ${Math.round(Number(body.expires_in) / 60)} minutes`,
      ok: true,
      concepts: [4, 5, 6],
      detail: {
        request,
        status: response.status,
        response: { access_token: `${access_token.slice(0, 12)}…`, ...rest, refresh_token: 'none issued' },
      },
    });
    return { token: access_token, expiresIn: Number(body.expires_in ?? 60) };
  }

  async #rpc(method: string, params: Record<string, unknown>): Promise<unknown> {
    const id = ++this.#id;
    const response = await this.#send({ jsonrpc: '2.0', id, method, params });
    this.#session = response.headers.get('Mcp-Session-Id') ?? this.#session;
    const message = await readReply(response, id);
    if (message.error) throw new Error(message.error.message);
    return message.result;
  }

  async #send(message: Record<string, unknown>, retried = false): Promise<Response> {
    const response = await this.deps.fetch(this.deps.mcpUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${await this.#accessToken()}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(this.#session ? { 'Mcp-Session-Id': this.#session } : {}),
        ...(this.#protocolVersion ? { 'MCP-Protocol-Version': this.#protocolVersion } : {}),
      },
      body: JSON.stringify(message),
    });
    // An expired or revoked token: get a new one, once.
    if (response.status === 401 && !retried) {
      this.#access = undefined;
      return this.#send(message, true);
    }
    if (response.status === 403) {
      const challenge = response.headers.get('WWW-Authenticate') ?? '';
      const needs = /scope="([^"]+)"/.exec(challenge)?.[1];
      throw new Error(needs ? `insufficient_scope: needs ${needs}` : 'forbidden');
    }
    if (!response.ok) throw new Error(`MCP server: HTTP ${response.status}`);
    return response;
  }

  /** A cached access token, or a new one: a fresh grant from the platform, exchanged. */
  async #accessToken(): Promise<string> {
    const now = Date.now() / 1000;
    if (this.#access && this.#access.expiresAt > now + 30) return this.#access.token;
    await this.discover();
    const exchanged = await this.exchange(await this.grant());
    if (!exchanged) throw new Error('The authorization server refused this agent');
    this.#access = { token: exchanged.token, expiresAt: now + exchanged.expiresIn };
    return exchanged.token;
  }
}

const isHttps = (value: unknown): value is string => {
  try {
    return typeof value === 'string' && new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
};

/** Whether two URLs are the same once parsed, so `https://host` and `https://host/` are. */
const sameUrl = (a: string, b: string) => {
  try {
    return new URL(a).href === new URL(b).href;
  } catch {
    return false;
  }
};

/**
 * Whether a resource identifier covers an endpoint: the same origin, and the endpoint's path is the
 * resource's or lies beneath it. `/mcp` covers `/mcp/tools`, and neither `/mcp-admin` nor `/mc` does.
 */
function covers(resource: string, endpoint: URL): boolean {
  let base: URL;
  try {
    base = new URL(resource);
  } catch {
    return false;
  }
  if (base.origin !== endpoint.origin || base.search || base.hash) return false;
  const prefix = base.pathname.replace(/\/+$/, '');
  return endpoint.pathname === prefix || endpoint.pathname.startsWith(`${prefix}/`);
}

/**
 * Where an authorization server publishes its metadata (RFC 8414 §3.1): the well-known segment
 * goes between the host and the issuer's path, not after the path.
 */
function authorizationServerMetadataUrl(issuer: string): string {
  const { origin, pathname } = new URL(issuer);
  return `${origin}/.well-known/oauth-authorization-server${pathname.replace(/\/+$/, '')}`;
}

/** The audiences a grant names, read without verifying it: the agent only decides where to send it. */
function grantAudiences(grant: string): string[] {
  try {
    const { aud } = decodeJwtPart(grant.split('.')[1] ?? '') as { aud?: unknown };
    return (Array.isArray(aud) ? aud : [aud]).filter((value): value is string => typeof value === 'string');
  } catch {
    return [];
  }
}

interface Reply {
  result?: unknown;
  error?: { message: string };
}

/**
 * The reply to request `id`. Streamable HTTP lets a server answer a POST with JSON or with a
 * server-sent event stream, which may carry notifications before the reply.
 */
async function readReply(response: Response, id: number): Promise<Reply> {
  const type = (response.headers.get('Content-Type') ?? '').split(';')[0].trim().toLowerCase();
  if (type !== 'text/event-stream') return (await response.json()) as Reply;
  if (!response.body) throw new Error('MCP server: empty event stream');

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      buffer += value ?? '';
      // Events end at a blank line; lines end in LF, CRLF or CR.
      for (let end = /\r\n\r\n|\n\n|\r\r/.exec(buffer); end; end = /\r\n\r\n|\n\n|\r\r/.exec(buffer)) {
        const event = buffer.slice(0, end.index);
        buffer = buffer.slice(end.index + end[0].length);
        const data = event
          .split(/\r\n|\n|\r/)
          .filter((line) => line.startsWith('data:'))
          .map((line) => line.slice('data:'.length).replace(/^ /, ''))
          .join('\n');
        if (!data) continue;
        const message = JSON.parse(data) as Reply & { id?: unknown };
        if (message.id === id && ('result' in message || 'error' in message)) return message;
      }
      if (done) break;
    }
  } finally {
    // The reply is all this request wanted; a server may hold the stream open after it.
    await reader.cancel().catch(() => {});
  }
  throw new Error('MCP server: the event stream ended without a reply');
}

function decodeJwtPart(part: string): unknown {
  const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
  const json = atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '='));
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(json, (c) => c.charCodeAt(0))));
}

function encodeJwtPart(value: unknown): string {
  let binary = '';
  for (const byte of new TextEncoder().encode(JSON.stringify(value))) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

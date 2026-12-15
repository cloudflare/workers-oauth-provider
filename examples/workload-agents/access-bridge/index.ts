import {
  OAuthResourceServer,
  insufficientScope,
  type AuthorizationServerBinding,
} from '@cloudflare/workers-oauth-provider';
import { env } from 'cloudflare:workers';
import type { AuthProps } from '../auth-server/index';
import { rpcError } from '../shared/mcp';
import { allowedTools, checkMessage, type ToolRule } from './rules';

/**
 * A bridge to an MCP server behind Cloudflare Access, for agents. Access admits people and service
 * tokens; it does not take Workload Authorization Grants.
 *
 * Agents can't reach a server whose whole hostname is an Access application: they hold no Access
 * credential. This Worker is an ordinary resource of `auth-server`, so agents reach it with the
 * tokens their grants earn. It applies a per-agent rule ([`rules.ts`](rules.ts)), then forwards
 * the request to the Access-protected server with one Access service token that only it holds,
 * naming the caller in `X-Agent-Issuer` and `X-Agent-Subject`. The upstream server can trust those
 * headers because only this Worker can get past Access with the service token, which is also why
 * the bridge never passes Access's own session cookie back to a caller.
 *
 * What the bridge costs: one shared secret remains (here, not in every
 * agent); per-agent rules live in this Worker, not in Access policies; and Access's own logs show
 * the service token, so per-agent attribution is in this Worker's logs.
 */

interface Env {
  AUTH_SERVER: AuthorizationServerBinding<AuthProps>;
  /** This bridge's resource identifier. */
  RESOURCE: string;
  /** The authorization server's issuer. */
  AUTH_ISSUER: string;
  /** The Access-protected MCP endpoint, for example an MCP server portal. */
  UPSTREAM_URL: string;
  /** The Access service token this bridge presents. Secrets. */
  ACCESS_CLIENT_ID: string;
  ACCESS_CLIENT_SECRET: string;
  /** Which upstream tools each caller may call. A caller no rule covers may call nothing. */
  TOOL_RULES: ToolRule[];
  /**
   * Tests only: reach the upstream over a Service Binding. A Service Binding skips Access entirely,
   * so never use one to reach a server Access is meant to protect.
   */
  UPSTREAM?: Fetcher;
}

/** Request headers MCP's Streamable HTTP transport uses, passed through to the upstream. */
const FORWARDED_HEADERS = ['accept', 'content-type', 'mcp-protocol-version', 'mcp-session-id', 'last-event-id'];

/**
 * Response headers passed back to the caller. Nothing else is: Access answers a valid service token
 * with a `Set-Cookie: CF_Authorization=…` for the application, and a caller holding that cookie
 * could reach the upstream directly, past this bridge and its rules.
 */
const RETURNED_HEADERS = ['content-type', 'cache-control', 'mcp-protocol-version', 'mcp-session-id'];

export default new OAuthResourceServer<Env, AuthProps>({
  resourceMetadata: {
    resource: (env as Env).RESOURCE,
    authorization_servers: [(env as Env).AUTH_ISSUER],
    resource_name: 'Access bridge',
  },
  requiredScopes: ['mcp:read'],
  validateToken: (env) => env.AUTH_SERVER.validateToken,
  handler: {
    async fetch(request, env, ctx) {
      // `requiredScopes` is what the resource advertises; holding the token to it is the handler's job.
      if (!ctx.auth.scope.includes('mcp:read')) return insufficientScope(ctx.auth, ['mcp:read']);

      const { principal } = ctx.props;
      const caller = principal.type === 'agent' ? principal.subject : principal.email;
      const issuer = principal.type === 'agent' ? principal.issuer : null;
      // GET opens the server's event stream and DELETE ends a session; only POST carries a message.
      if (!['GET', 'POST', 'DELETE'].includes(request.method)) {
        return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, POST, DELETE' } });
      }

      // The per-agent rule: which tools this caller may call through the bridge.
      let body: string | undefined;
      let tool: string | null = null;
      if (request.method === 'POST') {
        const checked = checkMessage(await request.text(), allowedTools(env.TOOL_RULES, principal));
        if (!checked.ok) {
          console.log(
            JSON.stringify({
              event: 'bridge.refused',
              caller,
              issuer,
              tool: checked.tool ?? null,
              why: checked.message,
            })
          );
          return rpcError(checked.id, checked.code, checked.message);
        }
        ({ body, tool } = checked);
      }

      const headers = new Headers();
      for (const name of FORWARDED_HEADERS) {
        const value = request.headers.get(name);
        if (value !== null) headers.set(name, value);
      }
      headers.set('CF-Access-Client-Id', env.ACCESS_CLIENT_ID);
      headers.set('CF-Access-Client-Secret', env.ACCESS_CLIENT_SECRET);
      headers.set('X-Agent-Subject', caller);
      if (issuer) headers.set('X-Agent-Issuer', issuer);

      console.log(JSON.stringify({ event: 'bridge.forward', caller, issuer, tool }));
      const upstream = new Request(env.UPSTREAM_URL, { method: request.method, headers, body });
      const response = await (env.UPSTREAM ? env.UPSTREAM.fetch(upstream) : fetch(upstream));

      // The body is streamed through as is, including server-sent events; the headers are not.
      const returned = new Headers();
      for (const name of RETURNED_HEADERS) {
        const value = response.headers.get(name);
        if (value !== null) returned.set(name, value);
      }
      return new Response(response.body, { status: response.status, headers: returned });
    },
  },
});

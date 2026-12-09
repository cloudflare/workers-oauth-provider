import {
  OAuthResourceServer,
  insufficientScope,
  type AuthorizationServerBinding,
} from '@cloudflare/workers-oauth-provider';
import { DurableObject, WorkerEntrypoint, env } from 'cloudflare:workers';
import type { AuthProps } from '../auth-server/index';
import { handleMcp } from '../shared/mcp';

/**
 * An MCP server that people and agents both call with tokens from `auth-server`. It has one code
 * path for both: who is calling is `ctx.props.principal`, and what they may do is `ctx.auth.scope`.
 */

interface Env {
  AUTH_SERVER: AuthorizationServerBinding<AuthProps>;
  /** This server's resource identifier. */
  RESOURCE: string;
  /** The authorization server's issuer. */
  AUTH_ISSUER: string;
  /** Optional: a log of every tool call and who made it, for an admin page to show. */
  CALL_LOG?: DurableObjectNamespace<CallLog>;
}

/** One tool call, as this server saw it. */
export interface CallRecord {
  at: string;
  /** The agent's issuer, which its subject is only unique within; null for a person. */
  issuer: string | null;
  who: string;
  type: 'agent' | 'person';
  name: string | null;
  tool: string;
  outcome: 'ok' | 'refused';
}

/** The server's own record of who called what, newest first. */
export class CallLog extends DurableObject {
  async record(entry: CallRecord): Promise<void> {
    const calls = (await this.ctx.storage.get<CallRecord[]>('calls')) ?? [];
    await this.ctx.storage.put('calls', [entry, ...calls].slice(0, 50));
  }

  async recent(limit = 20): Promise<CallRecord[]> {
    return ((await this.ctx.storage.get<CallRecord[]>('calls')) ?? []).slice(0, limit);
  }
}

/** An admin page's view of the log, reachable only over a Service Binding to this entrypoint. */
export class CallLogReader extends WorkerEntrypoint<Env> {
  async recent(limit = 20): Promise<CallRecord[]> {
    return this.env.CALL_LOG ? this.env.CALL_LOG.getByName('log').recent(limit) : [];
  }
}

const notes: string[] = [];

export default new OAuthResourceServer<Env, AuthProps>({
  resourceMetadata: {
    resource: (env as Env).RESOURCE,
    authorization_servers: [(env as Env).AUTH_ISSUER],
    resource_name: 'Workload agents example',
  },
  requiredScopes: ['mcp:read'],
  validateToken: (env) => env.AUTH_SERVER.validateToken,
  handler: {
    async fetch(request, env, ctx) {
      if (!ctx.auth.scope.includes('mcp:read')) return insufficientScope(ctx.auth, ['mcp:read']);

      // A plain GET answers "who am I?" as JSON, for platforms that call HTTPS APIs rather than MCP.
      if (request.method === 'GET') return Response.json({ principal: ctx.props.principal, scope: ctx.auth.scope });

      const { principal } = ctx.props;
      const record = (tool: string, outcome: CallRecord['outcome']) =>
        env.CALL_LOG?.getByName('log').record({
          at: new Date().toISOString(),
          issuer: principal.type === 'agent' ? principal.issuer : null,
          who: principal.type === 'agent' ? principal.subject : principal.email,
          type: principal.type,
          name: principal.type === 'agent' ? principal.name : null,
          tool,
          outcome,
        });

      return handleMcp(request, {
        name: 'workload-agents-example',
        tools: {
          whoami: {
            description: 'Says who is calling and what their token allows.',
            call: () => ({ principal: ctx.props.principal, scope: ctx.auth.scope }),
          },
          write_note: {
            description: 'Stores a note. Needs mcp:write.',
            scopes: ['mcp:read', 'mcp:write'],
            inputSchema: {
              type: 'object',
              properties: { text: { type: 'string', description: 'The note to store' } },
              required: ['text'],
            },
            call: (args) => {
              const text = String(args.text ?? '');
              notes.push(text);
              return { stored: true, text, by: ctx.props.principal };
            },
          },
        },
        // A tool needing more than the token has gets the MCP step-up challenge.
        beforeCall: (name, tool) => {
          const needed = tool.scopes ?? ['mcp:read'];
          const allowed = needed.every((s) => ctx.auth.scope.includes(s));
          ctx.waitUntil(record(name, allowed ? 'ok' : 'refused') ?? Promise.resolve());
          return allowed ? undefined : insufficientScope(ctx.auth, needed);
        },
      });
    },
  },
});

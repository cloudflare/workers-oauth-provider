import {
  OAuthResourceServer,
  insufficientScope,
  type AuthorizationServerBinding,
} from '@cloudflare/workers-oauth-provider';
import { DurableObject, WorkerEntrypoint, env } from 'cloudflare:workers';
import type { AuthProps } from '../auth-server/index';
import { ToolInputError, handleMcp } from '../shared/mcp';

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
  /** The server's own records: every tool call and who made it, and the notes callers left. */
  CALL_LOG: DurableObjectNamespace<CallLog>;
}

/** A note left with `write_note`. */
export interface Note {
  at: string;
  by: string;
  text: string;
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

/** The server's own records, newest first: who called what, and the notes callers left. */
export class CallLog extends DurableObject {
  async record(entry: CallRecord): Promise<void> {
    const calls = (await this.ctx.storage.get<CallRecord[]>('calls')) ?? [];
    await this.ctx.storage.put('calls', [entry, ...calls].slice(0, 50));
  }

  /** Keep a note. Resolves once it is written, so `write_note` reports only what was stored. */
  async addNote(note: Note): Promise<void> {
    const notes = (await this.ctx.storage.get<Note[]>('notes')) ?? [];
    await this.ctx.storage.put('notes', [note, ...notes].slice(0, 50));
  }

  async recent(limit = 20): Promise<CallRecord[]> {
    return ((await this.ctx.storage.get<CallRecord[]>('calls')) ?? []).slice(0, limit);
  }
}

/** An admin page's view of the log, reachable only over a Service Binding to this entrypoint. */
export class CallLogReader extends WorkerEntrypoint<Env> {
  async recent(limit = 20): Promise<CallRecord[]> {
    return this.env.CALL_LOG.getByName('log').recent(limit);
  }
}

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
      const who = principal.type === 'agent' ? principal.subject : principal.email;
      const log = env.CALL_LOG.getByName('log');
      const record = (tool: string, outcome: CallRecord['outcome']) =>
        log.record({
          at: new Date().toISOString(),
          issuer: principal.type === 'agent' ? principal.issuer : null,
          who,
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
              properties: { text: { type: 'string', maxLength: 2000, description: 'The note to store' } },
              required: ['text'],
            },
            call: async (args) => {
              const text = String(args.text ?? '');
              // A note is stored whole or not at all: never cut short and reported as stored.
              // Counted in characters (code points), as the schema's `maxLength` is: an emoji is one.
              if ([...text].length > 2000) throw new ToolInputError('text must be at most 2,000 characters');
              // In a Durable Object, not in this isolate's memory, which is gone at the next deploy.
              await log.addNote({ at: new Date().toISOString(), by: who, text });
              return { stored: true, text, by: ctx.props.principal };
            },
          },
        },
        // A tool needing more than the token has gets the MCP step-up challenge.
        beforeCall: (name, tool) => {
          const needed = tool.scopes ?? ['mcp:read'];
          const allowed = needed.every((s) => ctx.auth.scope.includes(s));
          ctx.waitUntil(record(name, allowed ? 'ok' : 'refused'));
          return allowed ? undefined : insufficientScope(ctx.auth, needed);
        },
      });
    },
  },
});

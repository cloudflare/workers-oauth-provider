import { verifyAccessJwt, type AccessEnv } from '../shared/access';
import { attack, runAgent, type AgentDeps, type AttackKind, type IdentitySource, type TraceEvent } from './agent';

/**
 * Serves the agent's two actions to a caller Access signed in:
 *
 * - `POST /run` with `{ "task": "...", "agent": "..." }`: do a task.
 * - `POST /attack` with `{ "kind": "replay" | "audience" | "forged" }`: try to break in, to show it fails.
 *   A forged grant names `impersonate` (`{ "name": "...", "subject": "..." }`) if the body has one.
 *
 * The agent acts as itself, not as the caller: its access to the MCP server comes from its own
 * identity, and the caller is only recorded as who asked. (An agent acting on a person's behalf is a
 * different grant, ID-JAG.) Without the Access check, anyone who could reach this Worker could make
 * the agent act with its identity.
 *
 * With `Accept: application/x-ndjson` the response streams one trace event per line as the run
 * happens; otherwise it is one JSON result at the end, or, if the run stopped (the authorization
 * server refused the agent, say), a 502 with the error and the steps up to it.
 */

/** The identities this Worker can act as. */
export interface AgentIdentities {
  /** Agent name to a source of fresh grants naming it. The first is the default. */
  agents: Record<string, IdentitySource>;
  /** A genuine grant for a different server, for the audience attack. */
  foreignAudience?: IdentitySource;
}

type Shared = Omit<AgentDeps, 'getIdentityToken' | 'trace'>;

export async function handleRun(
  request: Request,
  env: AccessEnv,
  shared: Shared,
  identities: AgentIdentities,
  ctx?: { waitUntil(promise: Promise<unknown>): void }
): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (request.method !== 'POST' || (pathname !== '/run' && pathname !== '/attack')) {
    return new Response('POST /run with {"task": "..."}, or POST /attack with {"kind": "replay"}', { status: 404 });
  }
  const caller = await verifyAccessJwt(request.headers.get('Cf-Access-Jwt-Assertion'), env);
  if (!caller) return new Response('Sign in through Cloudflare Access first', { status: 403 });

  let body: { task?: unknown; agent?: unknown; kind?: unknown; impersonate?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return new Response('Body must be JSON', { status: 400 });
  }
  if (typeof body !== 'object' || body === null) return new Response('Body must be a JSON object', { status: 400 });
  const names = Object.keys(identities.agents);
  const agent = typeof body.agent === 'string' ? body.agent : names[0];
  const getIdentityToken = identities.agents[agent];
  if (!getIdentityToken) return new Response(`agent must be one of: ${names.join(', ')}`, { status: 400 });

  let job: (trace: (event: TraceEvent) => void) => Promise<unknown>;
  if (pathname === '/run') {
    const task = body.task;
    if (typeof task !== 'string' || task.length === 0) return new Response('task is required', { status: 400 });
    job = (trace) => runAgent(task, { ...shared, getIdentityToken, trace });
  } else {
    const kind = body.kind;
    if (kind !== 'replay' && kind !== 'audience' && kind !== 'forged') {
      return new Response('kind must be replay, audience or forged', { status: 400 });
    }
    const target = body.impersonate as { name?: unknown; subject?: unknown } | undefined;
    const impersonate =
      typeof target?.name === 'string' && typeof target.subject === 'string'
        ? { name: target.name, subject: target.subject }
        : undefined;
    job = (trace) =>
      attack(kind as AttackKind, {
        ...shared,
        getIdentityToken,
        trace,
        getForeignAudienceToken: identities.foreignAudience,
        impersonate,
      });
  }
  console.log(JSON.stringify({ event: `agent.${pathname.slice(1)}`, askedBy: caller.email, agent }));

  if (!(request.headers.get('Accept') ?? '').includes('application/x-ndjson')) {
    const events: TraceEvent[] = [];
    try {
      const result = await job((event) => events.push(event));
      return Response.json({ askedBy: caller.email, agent, ...(result as object), events });
    } catch (error) {
      // The run stopped: a refused agent, say. Say so, with the steps that show why.
      const message = error instanceof Error ? error.message : String(error);
      return Response.json({ askedBy: caller.email, agent, error: message, events }, { status: 502 });
    }
  }

  // Stream each step as it happens.
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  const writer = writable.getWriter();
  const encoder = new TextEncoder();
  const started = Date.now();
  const emit = (event: TraceEvent | { kind: 'done' }) =>
    void writer.write(encoder.encode(`${JSON.stringify({ ...event, at: Date.now() - started })}\n`)).catch(() => {});
  const work = (async () => {
    emit({
      kind: 'note',
      title: `${caller.email} asked ${agent}`,
      ok: true,
      detail: { askedBy: caller.email, agent, ...body },
    });
    try {
      await job(emit);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      emit({ kind: 'note', title: 'The run stopped', ok: false, detail: { error: message } });
    } finally {
      emit({ kind: 'done' });
      await writer.close().catch(() => {});
    }
  })();
  ctx?.waitUntil(work);
  return new Response(readable, { headers: { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store' } });
}

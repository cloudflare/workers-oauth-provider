import { verifyAccessJwt, type AccessEnv } from '../shared/access';
import type { PolicyAdmin, PolicyLevel } from '../auth-server/index';
import type { CallLogReader } from '../mcp-server/index';
import page from './page.html';

/**
 * The live console: a page, behind Cloudflare Access, that drives the demo and shows it working.
 *
 * - `POST /api/run` and `/api/attack` go to the agent's Worker, carrying the caller's Access JWT so
 *   the agent checks for itself who asked. The agent streams its trace back. With `oidc_tokens`
 *   each agent is its own Worker, since a Worker's identity is the Worker.
 * - `GET /api/state` reads the live policy from the authorization server and the call log from the
 *   MCP server, each over a Service Binding to an entrypoint nothing public can reach.
 * - `POST /api/policy` changes one agent's level: read and write, read only, or blocked.
 *
 * The page names agents by the names in `AGENTS`; this Worker turns a name into the agent's issuer
 * and subject, so the page can only ever act on the agents configured here.
 */

/** An agent the console offers. */
interface ConsoleAgent {
  /** The name its Worker knows it by. */
  name: string;
  label: string;
  role: string;
  /** The issuer and subject its grants carry: together, what the authorization server's policy names it by. */
  issuer: string;
  subject: string;
  /** The Service Binding to its Worker. Defaults to `AGENT`. */
  worker?: string;
}

interface Env extends AccessEnv {
  AGENT?: Fetcher;
  POLICY_ADMIN: Service<PolicyAdmin>;
  CALL_LOG: Service<CallLogReader>;
  AGENTS: ConsoleAgent[];
  /** Where each piece runs, shown on the page. */
  LINKS: Record<string, string>;
}

/** The request's JSON object, or an empty one if the body is anything else. */
async function readBody(request: Request): Promise<Record<string, unknown>> {
  const body: unknown = await request.json().catch(() => null);
  return typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
}

function workerFor(env: Env, agent: ConsoleAgent): Fetcher | undefined {
  if (!agent.worker) return env.AGENT;
  return (env as unknown as Record<string, Fetcher | undefined>)[agent.worker];
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(page, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        },
      });
    }

    const assertion = request.headers.get('Cf-Access-Jwt-Assertion');
    const caller = await verifyAccessJwt(assertion, env);
    if (!caller || !assertion)
      return Response.json({ error: 'Sign in through Cloudflare Access first' }, { status: 403 });

    if (request.method === 'GET' && url.pathname === '/api/state') {
      const [levels, calls] = await Promise.all([
        env.POLICY_ADMIN.levels(env.AGENTS.map(({ issuer, subject }) => ({ issuer, subject }))),
        env.CALL_LOG.recent(25),
      ]);
      return Response.json({
        me: caller.email,
        agents: env.AGENTS.map(({ name, label, role, issuer, subject }, index) => ({
          name,
          label,
          role,
          issuer,
          subject,
          ...levels[index],
        })),
        calls,
        links: env.LINKS,
      });
    }

    if (request.method !== 'POST') return Response.json({ error: 'Not found' }, { status: 404 });
    const body = await readBody(request);
    const agent = env.AGENTS.find((candidate) => candidate.name === body.agent);
    if (!agent) return Response.json({ error: 'Unknown agent' }, { status: 400 });

    if (url.pathname === '/api/policy') {
      const level = (body.level ?? null) as PolicyLevel | null;
      await env.POLICY_ADMIN.setLevel({ issuer: agent.issuer, subject: agent.subject }, level);
      console.log(JSON.stringify({ event: 'console.policy', by: caller.email, agent: agent.name, level }));
      return Response.json({ ok: true });
    }

    if (url.pathname === '/api/run' || url.pathname === '/api/attack') {
      const worker = workerFor(env, agent);
      if (!worker) return Response.json({ error: 'Unknown agent' }, { status: 400 });
      // A forged grant names another agent the console knows.
      const target = env.AGENTS.find((candidate) => candidate !== agent && candidate.name === body.impersonate);
      return worker.fetch(`https://agent${url.pathname.slice('/api'.length)}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/x-ndjson',
          'Cf-Access-Jwt-Assertion': assertion,
        },
        body: JSON.stringify({
          ...body,
          impersonate: target ? { name: target.label, subject: target.subject } : undefined,
        }),
      });
    }

    return Response.json({ error: 'Not found' }, { status: 404 });
  },
} satisfies ExportedHandler<Env>;

import { WorkerEntrypoint } from 'cloudflare:workers';
import { grantForWorker, issueGrant, publicKeys, type GrantProps, type PlatformEnv } from './grants';

/**
 * A Workload Identity Provider of your own: a small agent platform that signs Workload
 * Authorization Grants (`typ: oauth-wag+jwt`) for the agents it runs. [`grants.ts`](grants.ts) has
 * the rules.
 *
 * - `POST /grants`: an agent's Worker presents its Cloudflare `oidc_tokens` token as a bearer
 *   token, with `{ "audience": "<authorization server>", "agent": "<name>" }`, and gets
 *   `{ "grant": "<JWT>" }` if that Worker is enrolled for that agent.
 * - `GET /.well-known/openid-configuration` and `/jwks.json`: what authorization servers fetch to
 *   trust this platform.
 *
 * Where the `oidc_tokens` binding isn't available yet, an agent Worker can bind its `IDENTITY` to
 * the `AgentIdentity` entrypoint instead, with props naming the agent:
 *
 *   "services": [{ "binding": "IDENTITY", "service": "wag-demo-platform", "entrypoint": "AgentIdentity",
 *                  "props": { "agent": "release-bot", "audience": "https://auth.example.com" } }]
 *
 * That trusts the account's deploys, since only they can bind to it, rather than a token Cloudflare
 * signed: any Worker in the account could claim any agent.
 */

/** Grants for an agent named by its binding's props, with no proof of which Worker asks. */
export class AgentIdentity extends WorkerEntrypoint<PlatformEnv, GrantProps> {
  getToken(): Promise<string> {
    const { agent, audience, nickname } = this.ctx.props;
    return issueGrant(this.env, { agent, audience, nickname });
  }
}

export default class DemoPlatform extends WorkerEntrypoint<PlatformEnv> {
  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (request.method === 'GET' && pathname === '/.well-known/openid-configuration') {
      return Response.json({ issuer: this.env.ISSUER, jwks_uri: `${this.env.ISSUER}/jwks.json` });
    }
    if (request.method === 'GET' && pathname === '/jwks.json') return Response.json(await publicKeys(this.env));

    if (request.method === 'POST' && pathname === '/grants') {
      const bearer = /^Bearer (.+)$/.exec(request.headers.get('Authorization') ?? '')?.[1] ?? null;
      const body: unknown = await request.json().catch(() => null);
      const wanted = typeof body === 'object' && body !== null ? (body as { agent?: unknown; audience?: unknown }) : {};
      const result = await grantForWorker(this.env, bearer, wanted);
      const headers = { 'Cache-Control': 'no-store' };
      if (!result.ok) {
        console.log(JSON.stringify({ event: 'platform.refused', error: result.error }));
        return Response.json(
          { error: result.error, error_description: result.description },
          { status: result.status, headers }
        );
      }
      console.log(JSON.stringify({ event: 'platform.grant', worker: result.worker, agent: result.agent }));
      return Response.json({ grant: result.grant, agent: result.agent, expires_in: 60 }, { headers });
    }
    return new Response('A Workload Identity Provider. POST /grants with a Worker identity token.', { status: 404 });
  }
}

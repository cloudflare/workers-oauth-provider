import { AuthorizationError, OAuthAuthorizationServer, type AuthRequest } from '@cloudflare/workers-oauth-provider';
import { DurableObject, WorkerEntrypoint, env } from 'cloudflare:workers';
import { verifyAccessJwt, type AccessEnv } from '../shared/access';
import { agentKey, type AgentRef } from '../shared/agents';
import {
  SCOPES,
  levelFor,
  words,
  workloadAuthorizationGrant,
  type AuthProps,
  type PolicyEnv,
  type PolicyLevel,
} from './policy';

export type { AuthProps, PolicyLevel, Principal } from './policy';

/**
 * One authorization server, two ways in:
 *
 * - People sign in at `/authorize` through Cloudflare Access, then get a token as usual.
 * - Agents present a short-lived identity token at `/oauth/token` and get a token with no client
 *   registration and no refresh token: a Workers agent its `oidc_tokens` token, a Claude agent its
 *   Workload Authorization Grant. [`policy.ts`](policy.ts) says which agents, and what each may do.
 *
 * Both get this server's tokens, so the resources behind it have one code path and read who is
 * calling from `ctx.props.principal`.
 */

interface Env extends AccessEnv, PolicyEnv {
  OAUTH_KV: KVNamespace;

  /** This server's issuer identifier, the origin it is served at. */
  AUTH_ISSUER: string;
  /** The resources it issues tokens for, space-separated. */
  RESOURCES: string;
}

/**
 * Live overrides of what each agent may do, one instance for the server, keyed by the agent's
 * issuer and subject. An admin page changes them through `PolicyAdmin`, and the next token exchange
 * sees the change: a Durable Object is read consistently everywhere, so a blocked agent can't get
 * another token.
 */
export class AgentPolicy extends DurableObject {
  async levels(): Promise<Record<string, PolicyLevel>> {
    return (await this.ctx.storage.get<Record<string, PolicyLevel>>('levels')) ?? {};
  }

  async setLevel(agent: AgentRef, level: PolicyLevel | null): Promise<void> {
    const levels = await this.levels();
    if (level) levels[agentKey(agent)] = level;
    else delete levels[agentKey(agent)];
    await this.ctx.storage.put('levels', levels);
  }
}

const authorizationServer = new OAuthAuthorizationServer<Env>({
  issuer: (env as Env).AUTH_ISSUER,
  resources: words((env as Env).RESOURCES),
  scopesSupported: SCOPES,
  clientIdMetadataDocumentEnabled: true,
  clientRegistrationEndpoint: '/oauth/register',
  workloadAuthorizationGrant,
});

/** `/authorize`, which Access protects: only people Access signed in reach the code below. */
async function authorize(request: Request, env: Env): Promise<Response> {
  const oauth = authorizationServer.getOAuthApi(env);

  let oauthRequest: AuthRequest;
  try {
    oauthRequest = await oauth.parseAuthRequest(request);
  } catch (error) {
    if (!(error instanceof AuthorizationError)) throw error;
    if (error.redirectTo) return Response.redirect(error.redirectTo, 302);
    return new Response(error.description, { status: 400 });
  }

  // Never trust the header without verifying it: anything that reaches the Worker another way
  // could set it.
  const person = await verifyAccessJwt(request.headers.get('Cf-Access-Jwt-Assertion'), env);
  if (!person) return new Response('Sign in through Cloudflare Access first', { status: 403 });

  // TODO: ask the person to approve this client before completing (see docs/consent-page.md).
  const { redirectTo } = await oauth.completeAuthorization({
    request: oauthRequest,
    userId: `person-${encodeURIComponent(person.email)}`,
    metadata: { email: person.email },
    scope: oauthRequest.scope.filter((scope) => SCOPES.includes(scope)),
    props: { principal: { type: 'person', email: person.email } } satisfies AuthProps,
  });
  return Response.redirect(redirectTo, 302);
}

export default class AuthServer extends WorkerEntrypoint<Env> {
  fetch(request: Request) {
    if (new URL(request.url).pathname === '/authorize') return authorize(request, this.env);
    return authorizationServer.fetch(request, this.env, this.ctx);
  }

  // Called by the resource Workers over their Service Bindings.
  validateToken(resource: string, token: string) {
    return authorizationServer.validateToken(resource, token, this.env);
  }
}

/** An admin page's view of the policy, reachable only over a Service Binding to this entrypoint. */
export class PolicyAdmin extends WorkerEntrypoint<Env> {
  /** Each agent's level, in the order asked. */
  levels(agents: AgentRef[]): Promise<Array<{ level: PolicyLevel; overridden: boolean }>> {
    return Promise.all(agents.map((agent) => levelFor(this.env, agent)));
  }

  async setLevel(agent: AgentRef, level: PolicyLevel | null): Promise<void> {
    if (!this.env.POLICY) throw new Error('No POLICY binding');
    if (level !== null && level !== 'write' && level !== 'read' && level !== 'blocked')
      throw new Error('Unknown level');
    await this.env.POLICY.getByName('policy').setLevel({ issuer: agent.issuer, subject: agent.subject }, level);
  }
}

import { AuthorizationError, CimdFetchError, OAuthAuthorizationServer } from '@cloudflare/workers-oauth-provider';
import { DurableObject, WorkerEntrypoint, env } from 'cloudflare:workers';
import { verifyAccessJwt, type AccessEnv } from '../shared/access';
import { agentKey, type AgentRef } from '../shared/agents';
import { consentPage } from './consent';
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
 * - People sign in at `/authorize` through Cloudflare Access, approve the client on a consent page
 *   ([`consent.ts`](consent.ts)), then get a token as usual.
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

/** How long a consent page can be answered: the lifetime of the library's own consent handle. */
const CONSENT_SECONDS = 600;

/** Where the person a consent page was shown to is kept, under a hash of the page's handle. */
async function shownToKey(handle: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(handle));
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `example-consent-shown-to:${hex}`;
}

/**
 * `/authorize`, which Access protects. A GET shows the consent page; the POST of its form is the
 * person's answer, and only an approval completes the authorization.
 *
 * Access says who the person is, not that they want this client to act for them. Without the page,
 * any client that could send a signed-in person to this URL would get their access.
 */
async function authorize(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'POST') {
    return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, POST' } });
  }
  const oauth = authorizationServer.getOAuthApi(env);
  // Never trust the header without verifying it: anything that reaches the Worker another way
  // could set it. Checked on the answer as well as on the page.
  const signedIn = () => verifyAccessJwt(request.headers.get('Cf-Access-Jwt-Assertion'), env);
  const signInFirst = () => new Response('Sign in through Cloudflare Access first', { status: 403 });

  try {
    if (request.method === 'GET') {
      const parsed = await oauth.parseAuthRequest(request);
      const person = await signedIn();
      if (!person) return signInFirst();
      // Offer only what this server can grant: a scope it would refuse at approval has no place on the page.
      const oauthRequest = { ...parsed, scope: parsed.scope.filter((scope) => SCOPES.includes(scope)) };
      const details = await oauth.describeConsent(oauthRequest);
      // The request is kept server-side; the form carries only a handle bound to this browser.
      const consent = await oauth.beginConsent(oauthRequest);
      // The page names one person. Remember who, so the answer is taken from them alone.
      await env.OAUTH_KV.put(await shownToKey(consent.handle), person.email, { expirationTtl: CONSENT_SECONDS });
      consent.headers.set('Content-Type', 'text/html; charset=utf-8');
      return new Response(consentPage(details, consent.handle, person.email), { headers: consent.headers });
    }

    const person = await signedIn();
    if (!person) return signInFirst();
    const form = await request.formData().catch(() => new FormData());
    const handle = String(form.get('handle') ?? '');
    // The browser's Access session can change between the page and its answer. An approval given
    // on a page that named one account must not authorize another.
    if ((await env.OAUTH_KV.get(await shownToKey(handle))) !== person.email) {
      return new Response('This page was shown to a different account. Start again from the app.', {
        status: 400,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
    if (form.get('decision') !== 'approve') {
      const denied = await oauth.denyConsent(request, handle); // back to the client with access_denied
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const approved = await oauth.approveConsent(request, handle, { scope: form.getAll('scope').map(String) });
    const { redirectTo } = await oauth.completeAuthorization({
      request: approved.request, // from storage, not from the form
      userId: `person-${encodeURIComponent(person.email)}`,
      metadata: { email: person.email },
      scope: approved.request.scope, // what the person left ticked
      props: { principal: { type: 'person', email: person.email } } satisfies AuthProps,
    });
    approved.headers.set('Location', redirectTo);
    return new Response(null, { status: 302, headers: approved.headers });
  } catch (error) {
    // A redirect back to the client is only safe once the client and its redirect URI are validated.
    if (error instanceof AuthorizationError && error.redirectTo) return Response.redirect(error.redirectTo, 302);
    if (error instanceof AuthorizationError || error instanceof CimdFetchError) {
      const message = error instanceof AuthorizationError ? error.description : 'This app could not be verified.';
      return new Response(message, { status: 400, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    throw error;
  }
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

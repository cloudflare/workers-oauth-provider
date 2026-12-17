import type { AccessEnv } from '../shared/access';
import type { IdentitySource } from './agent';
import { platformGrants } from './platform';
import { handleRun } from './run';
import { workersAiModel } from './workers-ai';

/**
 * An AI agent on Cloudflare Workers. Workers AI is its model; the MCP server's tools are its tools;
 * and its identity starts with the Worker's own, from an `oidc_tokens` binding. It stores no API
 * key, client secret or refresh token: every token it uses is minted for it and lasts minutes.
 *
 * With `PLATFORM_URL` set, the Worker's token goes to the agent's platform, a Workload Identity
 * Provider, which signs a Workload Authorization Grant naming the agent. Without it, the Worker's
 * token is itself presented to the authorization server: simpler, but that token is an identity
 * token (`typ: JWT`), not a Workload Authorization Grant, so only a server told to accept it will.
 */

/** The `oidc_tokens` binding: Cloudflare-signed tokens naming this Worker, for one audience. */
interface OidcTokenBinding {
  getToken(): Promise<string>;
}

interface Env extends AccessEnv {
  AI: Ai;
  /** This Worker's identity. Its audience is the platform's issuer, or without one the authorization server's. */
  IDENTITY: OidcTokenBinding;
  /** The agent's platform: the issuer URL of the Workload Identity Provider that vouches for it. */
  PLATFORM_URL?: string;
  /** With a platform: the authorization server its grants are for (the server's issuer identifier). */
  GRANT_AUDIENCE?: string;
  /** The agent this Worker runs, by the name its platform knows it by. */
  AGENT_NAME?: string;
  /**
   * Optional: more agents this Worker runs, by name. With a platform the values are unused (the
   * platform must have this Worker enrolled for each name). Without one, each value names another
   * identity binding: `{ "triage-bot": "IDENTITY_TRIAGE" }`.
   */
  MORE_AGENTS?: Record<string, string>;
  /** Optional, without a platform: a second binding whose audience is another server, for the audience attack. */
  IDENTITY_ELSEWHERE?: OidcTokenBinding;
  /** The MCP server this agent works with. */
  MCP_URL: string;
  /** A Workers AI model with function calling. */
  MODEL: string;
}

/** A server that is not this agent's, for the audience attack. */
const ELSEWHERE = 'https://elsewhere.example.com';

function identities(env: Env): { agents: Record<string, IdentitySource>; foreignAudience?: IdentitySource } {
  const name = env.AGENT_NAME ?? 'agent';
  const more = Object.entries(env.MORE_AGENTS ?? {});

  if (env.PLATFORM_URL) {
    const grants = platformGrants({
      platformUrl: env.PLATFORM_URL,
      getWorkerToken: () => env.IDENTITY.getToken(),
      fetch: (input, init) => fetch(input, init),
    });
    const audience = env.GRANT_AUDIENCE ?? '';
    const agents: Record<string, IdentitySource> = {};
    for (const agent of [name, ...more.map(([other]) => other)]) {
      agents[agent] = (trace) => grants({ agent, audience }, trace);
    }
    return { agents, foreignAudience: (trace) => grants({ agent: name, audience: ELSEWHERE }, trace) };
  }

  const bindings = env as unknown as Record<string, OidcTokenBinding | undefined>;
  const agents: Record<string, IdentitySource> = { [name]: () => env.IDENTITY.getToken() };
  for (const [agent, binding] of more) {
    const identity = bindings[binding];
    if (identity) agents[agent] = () => identity.getToken();
  }
  const elsewhere = env.IDENTITY_ELSEWHERE;
  return { agents, foreignAudience: elsewhere ? () => elsewhere.getToken() : undefined };
}

export default {
  fetch(request, env, ctx) {
    return handleRun(
      request,
      env,
      {
        mcpUrl: env.MCP_URL,
        model: workersAiModel(env.AI, env.MODEL),
        modelName: env.MODEL,
        fetch: (input, init) => fetch(input, init),
      },
      identities(env),
      ctx
    );
  },
} satisfies ExportedHandler<Env>;

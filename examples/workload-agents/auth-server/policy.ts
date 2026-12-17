import type { WagOptions, WagRegistration } from '@cloudflare/workers-oauth-provider';
import { agentKey, sameAgent, type AgentRef } from '../shared/agents';
import type { AgentPolicy } from './index';

/**
 * Which agents this server trusts, and what each may do: the `workloadAuthorizationGrant` option.
 * Kept apart from the Worker so it can be read, and tested, on its own.
 */

/** What an agent may do: read and write, read only, or nothing. */
export type PolicyLevel = 'write' | 'read' | 'blocked';

/** Who a token belongs to. Resources read it from `ctx.props.principal`. */
export type Principal =
  | { type: 'person'; email: string }
  | { type: 'agent'; issuer: string; subject: string; name: string | null; platform: string | null };

/** The props every token carries. */
export interface AuthProps {
  principal: Principal;
}

/** The configuration the policy reads. */
export interface PolicyEnv {
  /** Agents on Cloudflare Workers: the account whose Workers' identity tokens this server accepts. */
  CLOUDFLARE_ACCOUNT_ID?: string;
  /**
   * The Workers that may get in, as exact subjects (`worker:<id>`), space-separated. Any Worker in
   * the account can get a token for this server's audience, so naming each one is the only check
   * that tells them apart. Never match by prefix: that would also admit the Worker's Previews.
   */
  CLOUDFLARE_WORKER_SUBJECTS?: string;
  /** Tests and local development only: the issuer's keys given directly, instead of discovery. */
  CLOUDFLARE_OIDC_JWKS?: { keys: JsonWebKey[] };

  /**
   * Other platforms that sign Workload Authorization Grants, by issuer URL, space-separated, such
   * as this example's `demo-platform`. Keys come from each one's discovery document.
   */
  PLATFORM_ISSUERS?: string;
  /** Tests and local development only: those platforms' keys given directly, instead of discovery. */
  PLATFORM_JWKS?: { keys: JsonWebKey[] };

  /** Claude Managed Agents: the customers' issuer URLs, space-separated (`https://identity.anthropic.com/issuers/iss_…`). */
  MANAGED_AGENTS_ISSUERS?: string;
  /** Claude Managed Agents: if set, only agents running in this workspace get in. */
  MANAGED_AGENTS_WORKSPACE?: string;

  /** Claude Tag: your Claude organization ID (`org_…`). Claude Tag's issuer is shared by every organization. */
  CLAUDE_TAG_ORG_ID?: string;

  /** Agents allowed `mcp:write`, each named by issuer and subject. Every trusted agent gets `mcp:read`. */
  WRITER_AGENTS?: AgentRef[];
  /** Agents refused outright, each named by issuer and subject: the kill switch. */
  BLOCKED_AGENTS?: AgentRef[];
  /** Optional: live overrides of the two lists above, set through the `PolicyAdmin` entrypoint. */
  POLICY?: DurableObjectNamespace<AgentPolicy>;
}

const CLAUDE_TAG_ISSUER = 'https://identity.anthropic.com/agents';
const cloudflareIssuer = (accountId: string) => `https://oidc.cloudflare.com/accounts/${accountId}`;

/** The scopes this server issues. */
export const SCOPES = ['mcp:read', 'mcp:write'];

/** Split a space-separated variable. */
export const words = (value: string | undefined) => (value ?? '').split(/\s+/).filter(Boolean);

/**
 * An agent's level: a live override if there is one, else the configured lists. The agent is named
 * by issuer and subject, so an agent of one trusted issuer never gets what another issuer's agent
 * with the same subject was given.
 */
export async function levelFor(env: PolicyEnv, agent: AgentRef): Promise<{ level: PolicyLevel; overridden: boolean }> {
  const override = env.POLICY ? (await env.POLICY.getByName('policy').levels())[agentKey(agent)] : undefined;
  if (override) return { level: override, overridden: true };
  const listed = (list: AgentRef[] | undefined) => (list ?? []).some((entry) => sameAgent(entry, agent));
  if (listed(env.BLOCKED_AGENTS)) return { level: 'blocked', overridden: false };
  return { level: listed(env.WRITER_AGENTS) ? 'write' : 'read', overridden: false };
}

export const workloadAuthorizationGrant: WagOptions<PolicyEnv> = {
  // Which Workload Identity Providers this server trusts. A grant must match exactly one.
  async trustedIssuers({ iss, env }) {
    const registrations: WagRegistration[] = [];
    if (env.CLOUDFLARE_ACCOUNT_ID && iss === cloudflareIssuer(env.CLOUDFLARE_ACCOUNT_ID)) {
      // One issuer per account; keys from its discovery document, which lists ES256 and RS256.
      // Workers identity tokens are plain OIDC tokens rather than WAGs, so their `typ` is listed.
      // `JWT` is the usual one; Cloudflare's docs say only that the header has a `typ`.
      registrations.push({
        issuer: iss,
        typ: ['JWT', 'oauth-wag+jwt'],
        algorithms: ['ES256', 'RS256'],
        jwks: env.CLOUDFLARE_OIDC_JWKS,
      });
    }
    if (words(env.PLATFORM_ISSUERS).includes(iss)) {
      // A dedicated issuer, signing WAGs proper (typ oauth-wag+jwt). Keys from its discovery document.
      registrations.push({ issuer: iss, jwks: env.PLATFORM_JWKS });
    }
    if (words(env.MANAGED_AGENTS_ISSUERS).includes(iss)) {
      // One issuer per customer, so the issuer is the whole match. Keys come from its discovery document.
      registrations.push({ issuer: iss });
    }
    if (iss === CLAUDE_TAG_ISSUER && env.CLAUDE_TAG_ORG_ID) {
      // One issuer for every organization: the tenant claim keeps the others out. Anthropic doesn't
      // document Claude Tag's `typ`, and its sample code signs with `JWT`, so both are accepted.
      registrations.push({
        issuer: iss,
        tenant: { claim: 'tenant', value: env.CLAUDE_TAG_ORG_ID },
        typ: ['oauth-wag+jwt', 'JWT'],
      });
    }
    return registrations;
  },

  // What each agent may do. Authorize on the agent's issuer and subject, never on its nickname,
  // and decide which rules apply from the issuer that signed the grant, never from what the grant
  // says about itself.
  async mapClaims({ agent, claims, requestedScope, env }) {
    const isWorker = !!env.CLOUDFLARE_ACCOUNT_ID && agent.issuer === cloudflareIssuer(env.CLOUDFLARE_ACCOUNT_ID);
    if (isWorker && !words(env.CLOUDFLARE_WORKER_SUBJECTS).includes(agent.subject)) return null;
    if (env.MANAGED_AGENTS_WORKSPACE && words(env.MANAGED_AGENTS_ISSUERS).includes(agent.issuer)) {
      // A grant with no workspace claim is refused too.
      if (claims.workspace !== env.MANAGED_AGENTS_WORKSPACE) return null;
    }
    const { level } = await levelFor(env, agent);
    if (level === 'blocked') return null;
    const allowed = level === 'write' ? SCOPES : ['mcp:read'];
    const scope = requestedScope.length > 0 ? requestedScope.filter((s) => allowed.includes(s)) : ['mcp:read'];
    const principal: Principal = {
      type: 'agent',
      issuer: agent.issuer,
      subject: agent.subject,
      name: claims.nickname ?? null,
      platform: isWorker ? 'cloudflare-workers' : typeof claims.platform === 'string' ? claims.platform : null,
    };
    return { scope, props: { principal } satisfies AuthProps };
  },
};

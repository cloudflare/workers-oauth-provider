import { decodeJwt } from '../shared/jwt';
import type { TraceEvent } from './agent';

/**
 * The agent's side of its platform: trade this Worker's Cloudflare identity for a Workload
 * Authorization Grant naming the agent.
 *
 * The Worker's `oidc_tokens` token proves to the platform which Worker is asking. It is an identity
 * token (`typ: JWT`) for the platform alone, not a grant. What the platform signs in return is the
 * grant (`typ: oauth-wag+jwt`), for the authorization server the agent names.
 */
export interface PlatformOptions {
  /** The platform's issuer URL. The Worker's `oidc_tokens` binding must have it as its audience. */
  platformUrl: string;
  /** The Worker's `oidc_tokens` binding. */
  getWorkerToken: () => Promise<string>;
  /** `fetch`, replaceable so tests can route hostnames to Service Bindings. */
  fetch: typeof fetch;
}

/** A source of grants: for one of this Worker's agents, for one authorization server. */
export type GrantSource = (
  wanted: { agent: string; audience: string },
  trace?: (event: TraceEvent) => void
) => Promise<string>;

export function platformGrants(options: PlatformOptions): GrantSource {
  return async (wanted, trace) => {
    const workerToken = await options.getWorkerToken();
    trace?.({
      kind: 'identity',
      title: 'Cloudflare vouched for the Worker',
      ok: true,
      concepts: [1],
      detail: decodeJwt(workerToken) ?? {},
    });

    const response = await options.fetch(`${options.platformUrl}/grants`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${workerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(wanted),
    });
    const body = (await response.json().catch(() => ({}))) as { grant?: unknown; error?: unknown };
    if (!response.ok || typeof body.grant !== 'string') {
      trace?.({
        kind: 'identity',
        title: 'The platform would not vouch for this Worker',
        ok: false,
        concepts: [1],
        detail: { asked: wanted, status: response.status, response: body },
      });
      throw new Error(`The platform refused: ${typeof body.error === 'string' ? body.error : response.status}`);
    }
    return body.grant;
  };
}

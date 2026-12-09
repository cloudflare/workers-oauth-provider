import type { AccessEnv } from '../shared/access';
import type { ChatMessage, Model } from '../agent/agent';
import { platformGrants } from '../agent/platform';
import { handleRun } from '../agent/run';

/**
 * The agent Worker as the end-to-end test runs it. Everything is the real agent except two things
 * local development can't provide: Workers AI, replaced by a scripted model, and the public
 * internet, replaced by Service Bindings to the example's Workers. Its `IDENTITY` binding goes to
 * the stand-in for Cloudflare's OIDC issuer, and it trades that identity for grants at the real
 * `demo-platform`, which has this Worker enrolled for two agents.
 */

interface Env extends AccessEnv {
  IDENTITY: { getToken(): Promise<string> };
  /** The identity of a Worker the platform has not enrolled. */
  IDENTITY_STRANGER: { getToken(): Promise<string> };
  AUTH: Fetcher;
  MCP: Fetcher;
  PLATFORM: Fetcher;
  MCP_URL: string;
  PLATFORM_URL: string;
  GRANT_AUDIENCE: string;
}

/**
 * Plays the model: checks who it is with `whoami`, leaves a note with `write_note`, then answers
 * from what the tools returned.
 */
const scriptedModel: Model = async ({ messages, tools }) => {
  const results = messages.filter((m): m is Extract<ChatMessage, { role: 'tool' }> => m.role === 'tool');
  const has = (name: string) => tools.some((tool) => tool.name === name);
  if (results.length === 0 && has('whoami')) {
    return { toolCalls: [{ id: 'call_1', name: 'whoami', arguments: {} }] };
  }
  if (results.length === 1 && has('write_note')) {
    const { principal } = JSON.parse(results[0].content) as { principal: { subject: string } };
    return {
      toolCalls: [{ id: 'call_2', name: 'write_note', arguments: { text: `Checked in as ${principal.subject}` } }],
    };
  }
  const { principal } = JSON.parse(results[0].content) as { principal: { subject: string } };
  return { text: `I am ${principal.subject}, and I left a note.`, toolCalls: [] };
};

export default {
  fetch(request, env, ctx) {
    const routes: Record<string, Fetcher> = {
      'auth.example.com': env.AUTH,
      'mcp.example.com': env.MCP,
      'platform.example.com': env.PLATFORM,
    };
    const routed: typeof fetch = (input, init) => {
      const outbound = new Request(input, init);
      const route = routes[new URL(outbound.url).host];
      if (!route) throw new Error(`No route to ${outbound.url} in the test`);
      return route.fetch(outbound);
    };
    const grantsAs = (identity: { getToken(): Promise<string> }) =>
      platformGrants({ platformUrl: env.PLATFORM_URL, getWorkerToken: () => identity.getToken(), fetch: routed });
    const own = grantsAs(env.IDENTITY);
    const stranger = grantsAs(env.IDENTITY_STRANGER);
    const audience = env.GRANT_AUDIENCE;
    return handleRun(
      request,
      env,
      { mcpUrl: env.MCP_URL, model: scriptedModel, fetch: routed },
      {
        agents: {
          agent: (trace) => own({ agent: 'release-bot', audience }, trace),
          // The same Worker runs a second agent, which the authorization server's policy blocks.
          retired: (trace) => own({ agent: 'retired-bot', audience }, trace),
          // Another Worker asks to be release-bot.
          stranger: (trace) => stranger({ agent: 'release-bot', audience }, trace),
        },
        foreignAudience: (trace) => own({ agent: 'release-bot', audience: 'https://elsewhere.example.com' }, trace),
      },
      ctx
    );
  },
} satisfies ExportedHandler<Env>;

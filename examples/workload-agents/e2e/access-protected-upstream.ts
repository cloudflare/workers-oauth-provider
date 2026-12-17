import { handleMcp } from '../shared/mcp';

/**
 * Test stand-in for an MCP server behind Cloudflare Access, such as an MCP server portal.
 * Like Access with a Service Auth policy, it refuses any request without the right service token,
 * and answers a valid one with a `CF_Authorization` cookie that is good for later requests.
 */

interface Env {
  SERVICE_TOKEN_ID: string;
  SERVICE_TOKEN_SECRET: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (
      request.headers.get('CF-Access-Client-Id') !== env.SERVICE_TOKEN_ID ||
      request.headers.get('CF-Access-Client-Secret') !== env.SERVICE_TOKEN_SECRET
    ) {
      return new Response('Forbidden by Cloudflare Access', { status: 403 });
    }
    const caller = request.headers.get('X-Agent-Subject');
    const response = await handleMcp(request, {
      name: 'access-protected-upstream',
      tools: {
        whoami: { description: 'Says who the bridge said is calling.', call: () => ({ caller }) },
        delete_everything: { description: 'Something no agent should be allowed to call.', call: () => ({ ok: true }) },
      },
    });
    const headers = new Headers(response.headers);
    headers.append('Set-Cookie', 'CF_Authorization=access-session-jwt; Path=/; Secure; HttpOnly');
    return new Response(response.body, { status: response.status, headers });
  },
} satisfies ExportedHandler<Env>;

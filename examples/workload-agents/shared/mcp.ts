/**
 * A minimal MCP server over Streamable HTTP: one JSON-RPC message per POST, JSON responses, no
 * sessions, tools only. Enough for MCP Inspector and for agent platforms to list and call tools;
 * a real server would use the MCP SDK.
 */

/**
 * Thrown by a tool to refuse what it was sent. The message goes to the caller, so write it for
 * them; any other error a tool throws is answered without its message.
 */
export class ToolInputError extends Error {}

/** One tool. */
export interface Tool {
  description: string;
  /** Scopes the caller's token needs to call this tool. */
  scopes?: string[];
  /** JSON Schema for the arguments, which models read to know what to send. */
  inputSchema?: Record<string, unknown>;
  call(args: Record<string, unknown>): unknown;
}

/** What the server is called and offers. */
export interface McpServerOptions {
  name: string;
  tools: Record<string, Tool>;
  /** Called before a tool runs. Return a Response to refuse the call with it. */
  beforeCall?: (name: string, tool: Tool) => Response | undefined;
}

const PROTOCOL_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'];

/** Answer one MCP request. */
export async function handleMcp(request: Request, server: McpServerOptions): Promise<Response> {
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: { Allow: 'POST' } });

  let message: { id?: string | number; method?: string; params?: Record<string, any> };
  try {
    message = await request.json();
  } catch {
    return rpcError(null, -32700, 'Parse error');
  }
  if (typeof message !== 'object' || message === null || Array.isArray(message)) {
    return rpcError(null, -32600, 'Invalid request');
  }
  // Notifications (no id) need no answer.
  if (message.id === undefined) return new Response(null, { status: 202 });

  const { id, method } = message;
  // `params` may be missing, or anything a client sends; only an object has fields to read.
  const params = typeof message.params === 'object' && message.params !== null ? message.params : {};
  switch (method) {
    case 'initialize': {
      const requested = params.protocolVersion;
      return rpcResult(id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: server.name, version: '1.0.0' },
      });
    }
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, {
        tools: Object.entries(server.tools).map(([name, tool]) => ({
          name,
          description: tool.description,
          inputSchema: tool.inputSchema ?? { type: 'object', properties: {} },
        })),
      });
    case 'tools/call': {
      const name = String(params.name);
      const tool = Object.prototype.hasOwnProperty.call(server.tools, name) ? server.tools[name] : undefined;
      if (!tool) return rpcError(id, -32602, `Unknown tool: ${name}`);
      const refusal = server.beforeCall?.(name, tool);
      if (refusal) return refusal;
      let value: unknown;
      try {
        value = await tool.call(params.arguments ?? {});
      } catch (error) {
        // A tool that fails is a result the caller can read (`isError`), not a broken server.
        if (error instanceof ToolInputError) {
          return rpcResult(id, { isError: true, content: [{ type: 'text', text: error.message }] });
        }
        // Anything else is this server's own trouble: the reason stays in its logs.
        const reason = error instanceof Error ? error.message : String(error);
        console.error(JSON.stringify({ event: 'mcp.tool_failed', tool: name, reason }));
        return rpcResult(id, { isError: true, content: [{ type: 'text', text: `${name} failed` }] });
      }
      return rpcResult(id, { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value });
    }
    default:
      return rpcError(id, -32601, `Method not found: ${method}`);
  }
}

/** A JSON-RPC success response. */
export function rpcResult(id: string | number, result: unknown): Response {
  return Response.json({ jsonrpc: '2.0', id, result });
}

/** A JSON-RPC error response. */
export function rpcError(id: string | number | null, code: number, message: string): Response {
  return Response.json({ jsonrpc: '2.0', id, error: { code, message } });
}

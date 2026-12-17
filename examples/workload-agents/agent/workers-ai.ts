import type { ChatMessage, Model, ToolCall, ToolSpec } from './agent';

/**
 * A `Model` backed by Workers AI, using Chat Completions-style tool calling. Handles both shapes
 * Workers AI models answer in: Chat Completions (`choices[0].message.tool_calls`) and the Workers AI
 * shape (`response` and `tool_calls`).
 */
export function workersAiModel(ai: Ai, model: string): Model {
  // Model IDs are a typed union in workers-types; this example takes the ID from configuration.
  const run = ai.run.bind(ai) as unknown as (model: string, inputs: Record<string, unknown>) => Promise<unknown>;
  return async ({ messages, tools }) => {
    const result = await run(model, {
      messages: messages satisfies ChatMessage[],
      tools: tools.map((tool: ToolSpec) => ({
        type: 'function',
        function: { name: tool.name, description: tool.description, parameters: tool.inputSchema },
      })),
    });
    return parseReply(result);
  };
}

interface RawToolCall {
  id?: string;
  name?: string;
  arguments?: unknown;
  function?: { name?: string; arguments?: unknown };
}

function parseReply(result: unknown): { text?: string; toolCalls: ToolCall[] } {
  const value = result as {
    response?: string;
    tool_calls?: RawToolCall[];
    choices?: Array<{ message?: { content?: string | null; tool_calls?: RawToolCall[] } }>;
  };
  const message = value.choices?.[0]?.message;
  const text = (message ? message.content : value.response) ?? undefined;
  const calls = (message ? message.tool_calls : value.tool_calls) ?? [];
  return {
    text,
    toolCalls: calls.map((call, index) => ({
      id: call.id ?? `call_${index}`,
      name: String(call.function?.name ?? call.name),
      arguments: parseArguments(call.function?.arguments ?? call.arguments),
    })),
  };
}

function parseArguments(raw: unknown): Record<string, unknown> {
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed === 'object' && parsed !== null ? parsed : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {};
}

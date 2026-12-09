import { describe, expect, it } from 'vitest';
import { workersAiModel } from './agent/workers-ai';

// The Workers AI adapter, against both reply shapes Workers AI models use. The e2e test replaces
// Workers AI with a scripted model, since Workers AI isn't available in local development.

function fakeAi(reply: unknown) {
  const calls: Array<{ model: string; inputs: any }> = [];
  const ai = {
    run: async (model: string, inputs: unknown) => {
      calls.push({ model, inputs });
      return reply;
    },
  } as unknown as Ai;
  return { ai, calls };
}

const tools = [{ name: 'whoami', description: 'Who am I?', inputSchema: { type: 'object', properties: {} } }];
const messages = [{ role: 'user' as const, content: 'Who are you?' }];

describe('workersAiModel', () => {
  it('sends the MCP tools as Chat Completions functions', async () => {
    const { ai, calls } = fakeAi({ response: 'hi' });
    await workersAiModel(ai, '@cf/zai-org/glm-4.7-flash')({ messages, tools });
    expect(calls[0].model).toBe('@cf/zai-org/glm-4.7-flash');
    expect(calls[0].inputs.tools).toEqual([
      { type: 'function', function: { name: 'whoami', description: 'Who am I?', parameters: tools[0].inputSchema } },
    ]);
  });

  it('reads a Chat Completions reply', async () => {
    const { ai } = fakeAi({
      choices: [
        {
          message: {
            content: null,
            tool_calls: [{ id: 'call_7', type: 'function', function: { name: 'whoami', arguments: '{"x":1}' } }],
          },
        },
      ],
    });
    expect(await workersAiModel(ai, 'm')({ messages, tools })).toEqual({
      text: undefined,
      toolCalls: [{ id: 'call_7', name: 'whoami', arguments: { x: 1 } }],
    });
  });

  it('reads a Workers AI reply', async () => {
    const { ai } = fakeAi({ response: 'Done.', tool_calls: [{ name: 'whoami', arguments: { y: 2 } }] });
    expect(await workersAiModel(ai, 'm')({ messages, tools })).toEqual({
      text: 'Done.',
      toolCalls: [{ id: 'call_0', name: 'whoami', arguments: { y: 2 } }],
    });
  });

  it('treats unparseable arguments as none', async () => {
    const { ai } = fakeAi({ tool_calls: [{ name: 'whoami', arguments: '{not json' }] });
    expect((await workersAiModel(ai, 'm')({ messages, tools })).toolCalls[0].arguments).toEqual({});
  });
});

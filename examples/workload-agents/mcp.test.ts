import { describe, expect, it, vi } from 'vitest';
import { ToolInputError, handleMcp } from './shared/mcp';

// The example's minimal MCP server, on its own.

const call = (name: string) =>
  new Request('https://mcp.example.com/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: {} } }),
  });

describe('a tool that refuses its input', () => {
  it('tells the caller why, since the reason is about what they sent', async () => {
    const response = await handleMcp(call('write_note'), {
      name: 'test',
      tools: {
        write_note: {
          description: 'Stores a note.',
          call: () => {
            throw new ToolInputError('text must be at most 2,000 characters');
          },
        },
      },
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      result: { isError: true, content: [{ type: 'text', text: 'text must be at most 2,000 characters' }] },
    });
  });
});

describe('a tool that throws', () => {
  it('is answered as a failed tool call the caller can read, not as a broken server', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await handleMcp(call('write_note'), {
      name: 'test',
      tools: {
        write_note: {
          description: 'Stores a note.',
          call: () => {
            throw new Error('storage unreachable at 10.0.0.7');
          },
        },
      },
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(body.result.isError).toBe(true);
    // The caller learns that it failed, not what the server's internals said.
    expect(JSON.stringify(body)).not.toContain('10.0.0.7');
    expect(logged).toHaveBeenCalledOnce();
    logged.mockRestore();
  });
});

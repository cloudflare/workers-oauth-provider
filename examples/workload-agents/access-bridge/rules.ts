import type { Principal } from '../auth-server/policy';
import { sameAgent } from '../shared/agents';

/**
 * What the bridge lets through. Everything here fails closed: a request the bridge cannot read as
 * one JSON-RPC message, or whose method it has no rule for, is refused rather than forwarded.
 */

/**
 * Which upstream tools a caller may call. An agent is named by issuer and subject, a person by
 * email, and a rule naming neither is for everyone else. A caller no rule covers may call nothing.
 */
export type ToolRule =
  | { issuer: string; subject: string; tools: string[] }
  | { email: string; tools: string[] }
  | { tools: string[] };

/** The tools a caller may call: its own rule if it has one, else the rule for everyone else. */
export function allowedTools(rules: readonly ToolRule[], principal: Principal): string[] {
  const own = rules.find((rule) =>
    'subject' in rule
      ? principal.type === 'agent' && sameAgent(rule, principal)
      : 'email' in rule && principal.type === 'person' && rule.email === principal.email
  );
  return (own ?? rules.find((rule) => !('subject' in rule) && !('email' in rule)))?.tools ?? [];
}

/** Methods that reach the upstream with no rule: they neither run a tool nor read its data. */
const OPEN_METHODS = new Set(['initialize', 'ping', 'tools/list']);

/** A message the bridge will forward, or the JSON-RPC error it answers with instead. */
export type CheckedMessage =
  | { ok: true; body: string; tool: string | null }
  | { ok: false; id: string | number | null; code: number; message: string; tool?: string };

/**
 * Check one POST body against the caller's tools. The body to forward is serialized again from what
 * was checked, so the upstream cannot read the request differently than the bridge did (duplicate
 * keys, say).
 */
export function checkMessage(text: string, tools: readonly string[]): CheckedMessage {
  let message: unknown;
  try {
    message = JSON.parse(text);
  } catch {
    return { ok: false, id: null, code: -32700, message: 'Parse error' };
  }
  // One message per request: a batch could carry a tool call the rule never sees.
  if (typeof message !== 'object' || message === null || Array.isArray(message)) {
    return { ok: false, id: null, code: -32600, message: 'The bridge takes one JSON-RPC message per request' };
  }
  const { id: rawId, method, params } = message as { id?: unknown; method?: unknown; params?: unknown };
  const id = typeof rawId === 'string' || typeof rawId === 'number' ? rawId : null;
  const forward: CheckedMessage = { ok: true, body: JSON.stringify(message), tool: null };

  // A reply to something the upstream asked the caller: it invokes nothing.
  if (method === undefined) return forward;
  if (typeof method !== 'string') return { ok: false, id, code: -32600, message: 'Invalid request' };
  if (OPEN_METHODS.has(method) || method.startsWith('notifications/')) return forward;

  if (method === 'tools/call') {
    const name = (params as { name?: unknown } | null | undefined)?.name;
    if (typeof name !== 'string') return { ok: false, id, code: -32602, message: 'tools/call needs a tool name' };
    if (!tools.includes(name)) {
      return { ok: false, id, code: -32001, message: `${name} is not allowed for this caller`, tool: name };
    }
    return { ...forward, tool: name };
  }
  // Resources, prompts and anything newer: no rule covers them, so they stay closed.
  return { ok: false, id, code: -32601, message: `${method} is not available through this bridge` };
}

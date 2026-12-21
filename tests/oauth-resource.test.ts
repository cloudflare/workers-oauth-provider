import { describe, expect, it } from 'vitest';
import { findCoveringResource } from '../src/oauth-resource';

describe('findCoveringResource', () => {
  const mcp = 'https://mcp.example.com/mcp';
  const origin = 'https://mcp.example.com';

  it.each([
    ['adds a query to a resource without one', `${mcp}?codemode=false`, [mcp], mcp],
    ['adds several parameters', `${mcp}?codemode=false&truncate=false`, [mcp], mcp],
    ['keeps the resource query and adds one', `${mcp}?tenant=a&mode=x`, [`${mcp}?tenant=a`], `${mcp}?tenant=a`],
    ['prefers the most specific resource', `${mcp}?tenant=a&mode=x`, [mcp, `${mcp}?tenant=a`], `${mcp}?tenant=a`],
    ['ignores ASCII-insensitive host spelling via URL origin', 'https://MCP.example.com/mcp?x=1', [mcp], mcp],
    ['names a bare-origin resource from a path on its origin', mcp, [origin], origin],
    ['names a bare-origin resource from a deeper path', `${mcp}/sse`, [origin], origin],
    ['names a bare-origin resource from a path with a query', `${mcp}?codemode=false`, [origin], origin],
    ['prefers a resource at the indicator path over a bare origin', `${mcp}?x=1`, [origin, mcp], mcp],
    ['prefers a resource at the indicator path when the query is empty', `${mcp}?`, [origin, mcp], mcp],
    [
      'falls back to the bare origin when the other resource is elsewhere',
      'https://mcp.example.com/other',
      [origin, mcp],
      origin,
    ],
  ])('%s', (_label, requested, configured, expected) => {
    expect(findCoveringResource(requested, configured)).toBe(expected);
  });

  it.each([
    ['has no query', mcp, [mcp]],
    ['changes the path', 'https://mcp.example.com/mcp/sub?x=1', [mcp]],
    ['is a path under a resource that has a path', 'https://mcp.example.com/mcp/sub', [mcp]],
    ['is a path on another origin than a bare-origin resource', 'https://evil.example.com/mcp', [origin]],
    ['is a path on another port than a bare-origin resource', 'https://mcp.example.com:8443/mcp', [origin]],
    [
      'is a path under a bare origin that carries a query',
      'https://mcp.example.com/mcp',
      ['https://mcp.example.com/?tenant=a'],
    ],
    ['is a path covered equally by two bare origins', 'https://mcp.example.com/mcp', [origin, `${origin}/`]],
    [
      'spells out the default port of a resource next to a bare origin',
      'https://mcp.example.com:443/mcp',
      [origin, mcp],
    ],
    ['changes the origin', 'https://evil.example.com/mcp?x=1', [mcp]],
    ['changes the port', 'https://mcp.example.com:8443/mcp?x=1', [mcp]],
    ['drops a resource query parameter', `${mcp}?mode=x`, [`${mcp}?tenant=a`]],
    ['changes a resource query value', `${mcp}?tenant=b`, [`${mcp}?tenant=a`]],
    ['is covered equally by two resources', `${mcp}?tenant=a&region=eu`, [`${mcp}?tenant=a`, `${mcp}?region=eu`]],
    ['is not a URL', 'not a url?x=1', [mcp]],
  ])('names no resource when the value %s', (_label, requested, configured) => {
    expect(findCoveringResource(requested, configured)).toBeUndefined();
  });
});

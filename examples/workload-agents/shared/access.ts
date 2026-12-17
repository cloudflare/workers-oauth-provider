/**
 * Verifies the `Cf-Access-Jwt-Assertion` header Cloudflare Access adds after it signs a person in.
 *
 * Access protects only this Worker's `/authorize` path (a self-hosted Access application on that
 * path), so people sign in with the organization's identity provider, under its Access policies,
 * before this server issues them a token. See
 * https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/
 */

export interface AccessEnv {
  /** The team domain, `https://<team>.cloudflareaccess.com`: the JWT's issuer. */
  ACCESS_TEAM_DOMAIN: string;
  /** The Access application's AUD tag, the JWT's audience; space-separated when several apps front this Worker. */
  ACCESS_AUD: string;
  /**
   * Access's signing keys, given directly. Only for tests and local development, where Access is
   * not in front of the Worker; otherwise they are fetched from the team's `/cdn-cgi/access/certs`.
   */
  ACCESS_JWKS?: { keys: JsonWebKey[] };
}

/**
 * Who Access let through: a person's email, or, for an Access service token admitted by a Service
 * Auth policy, `service:<client ID>`.
 */
export interface AccessIdentity {
  email: string;
}

let certs: { team: string; keys: JsonWebKey[]; expiresAt: number } | undefined;

async function accessKeys(env: AccessEnv): Promise<JsonWebKey[]> {
  if (env.ACCESS_JWKS) return env.ACCESS_JWKS.keys;
  const now = Date.now();
  if (certs?.team === env.ACCESS_TEAM_DOMAIN && certs.expiresAt > now) return certs.keys;
  const response = await fetch(`${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`);
  if (!response.ok) throw new Error(`Access certs: HTTP ${response.status}`);
  const { keys } = (await response.json()) as { keys: JsonWebKey[] };
  certs = { team: env.ACCESS_TEAM_DOMAIN, keys, expiresAt: now + 5 * 60_000 };
  return keys;
}

function decode(part: string): Uint8Array {
  const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=')), (c) =>
    c.charCodeAt(0)
  );
}

/** Returns the person an Access JWT names, or null if it is missing or doesn't verify. */
export async function verifyAccessJwt(token: string | null, env: AccessEnv): Promise<AccessIdentity | null> {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(decode(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(decode(parts[1])));
    if (header.alg !== 'RS256') return null;

    const jwk = (await accessKeys(env)).find((key) => (key as { kid?: string }).kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, [
      'verify',
    ]);
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      decode(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );
    if (!valid) return null;

    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const accepted = env.ACCESS_AUD.split(/\s+/).filter(Boolean);
    if (claims.iss !== env.ACCESS_TEAM_DOMAIN || !accepted.some((aud) => audiences.includes(aud))) return null;
    if (typeof claims.exp !== 'number' || claims.exp <= Date.now() / 1000) return null;
    if (typeof claims.email === 'string' && claims.email.length > 0) return { email: claims.email };
    if (typeof claims.common_name === 'string' && claims.common_name.length > 0) {
      return { email: `service:${claims.common_name}` };
    }
    return null;
  } catch {
    return null;
  }
}

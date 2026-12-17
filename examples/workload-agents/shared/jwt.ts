/**
 * The few JWT operations the example's own Workers need: reading one, verifying one against a JWK
 * Set (ES256 or RS256), and signing one with ES256. The authorization server does not use these;
 * `@cloudflare/workers-oauth-provider` verifies grants itself.
 */

/** A compact JWT's header and claims. */
export interface DecodedJwt {
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
}

function fromBase64Url(part: string): Uint8Array {
  const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=')), (c) =>
    c.charCodeAt(0)
  );
}

/** Base64url without padding, as JOSE uses. */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const encodeJson = (value: unknown) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));

/** Read a JWT without verifying it, or null if it isn't one. Only for showing what a token says. */
export function decodeJwt(token: string): DecodedJwt | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const [header, claims] = parts.slice(0, 2).map((part) => JSON.parse(new TextDecoder().decode(fromBase64Url(part))));
    const isObject = (value: unknown) => typeof value === 'object' && value !== null && !Array.isArray(value);
    return isObject(header) && isObject(claims) ? { header, claims } : null;
  } catch {
    return null;
  }
}

const ALGORITHMS = {
  ES256: {
    kty: 'EC',
    importParams: { name: 'ECDSA', namedCurve: 'P-256' },
    verifyParams: { name: 'ECDSA', hash: 'SHA-256' },
  },
  RS256: {
    kty: 'RSA',
    importParams: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    verifyParams: { name: 'RSASSA-PKCS1-v1_5' },
  },
} as const;

/**
 * Verify a JWT's signature and its time claims, and return what it says, or null. The key is the
 * one in `keys` the header's `kid` names, and it must be of the header's algorithm. The caller
 * still has to check who signed it (`iss`) and who it is for (`aud`).
 */
export async function verifyJwt(
  token: string,
  keys: readonly JsonWebKey[],
  now = Math.floor(Date.now() / 1000)
): Promise<DecodedJwt | null> {
  const decoded = decodeJwt(token);
  if (!decoded) return null;
  const { alg, kid } = decoded.header;
  if (alg !== 'ES256' && alg !== 'RS256') return null;
  const algorithm = ALGORITHMS[alg];
  const jwk = keys.find((key) => (key as { kid?: string }).kid === kid && key.kty === algorithm.kty);
  if (typeof kid !== 'string' || !jwk) return null;

  try {
    const [header, claims, signature] = token.split('.');
    const key = await crypto.subtle.importKey('jwk', jwk, algorithm.importParams, false, ['verify']);
    const valid = await crypto.subtle.verify(
      algorithm.verifyParams,
      key,
      fromBase64Url(signature),
      new TextEncoder().encode(`${header}.${claims}`)
    );
    if (!valid) return null;
  } catch {
    return null;
  }

  const { exp, nbf } = decoded.claims;
  if (typeof exp !== 'number' || exp <= now) return null;
  // A minute's allowance for a clock that runs behind the signer's.
  if (nbf !== undefined && (typeof nbf !== 'number' || nbf > now + 60)) return null;
  return decoded;
}

/** Sign a JWT with ES256. WebCrypto's ECDSA signature is r || s, which is the JOSE format. */
export async function signEs256Jwt(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  claims: Record<string, unknown>
): Promise<string> {
  const input = `${encodeJson({ alg: 'ES256', ...header })}.${encodeJson(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(input)
  );
  return `${input}.${toBase64Url(new Uint8Array(signature))}`;
}

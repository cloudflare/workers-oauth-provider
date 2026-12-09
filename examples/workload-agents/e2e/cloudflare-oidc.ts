import { WorkerEntrypoint } from 'cloudflare:workers';

/**
 * Test stand-in for Cloudflare's per-account OIDC issuer and the Workers `oidc_tokens` binding,
 * which are not available in local development.
 *
 * `WorkerIdentity` behaves like an `oidc_tokens` binding: `getToken()` returns a JWT for one fixed
 * audience, naming the Worker (`worker:<id>`), valid for five minutes, with a new `jti` each time.
 * The default entrypoint lets the test sign tokens for other Workers, Previews and audiences, as the
 * real issuer would for other Workers in the same account.
 */

interface Env {
  /** `https://oidc.cloudflare.com/accounts/<account id>` in production. */
  ISSUER: string;
  /** An ES256 private key, as a JWK. */
  SIGNING_KEY: string;
  /** The agent binding's audience: the authorization server's issuer. */
  AUDIENCE: string;
  /** The agent Worker's ID. */
  WORKER_ID: string;
}

let cached: { source: string; key: Promise<CryptoKey> } | undefined;

function signingKey(env: Env): Promise<CryptoKey> {
  if (cached?.source !== env.SIGNING_KEY) {
    const jwk = JSON.parse(env.SIGNING_KEY) as JsonWebKey;
    const key = crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
    cached = { source: env.SIGNING_KEY, key };
  }
  return cached.key;
}

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const encodeJson = (value: unknown) => base64Url(new TextEncoder().encode(JSON.stringify(value)));

/** Sign a token with the claims Cloudflare documents for `oidc_tokens`. */
async function signWorkerToken(env: Env, subject: string, audience: string): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  const [, workerId, , previewId] = subject.split(':');
  const header = { alg: 'ES256', typ: 'JWT', kid: 'cf-test-1' };
  const claims = {
    iss: env.ISSUER,
    sub: subject,
    aud: audience,
    iat,
    nbf: iat,
    exp: iat + 300,
    jti: crypto.randomUUID(),
    execution: previewId ? 'preview' : 'deployed',
    worker_id: workerId,
    ...(previewId ? { preview_id: previewId } : {}),
    version_id: 'test-version',
  };
  const input = `${encodeJson(header)}.${encodeJson(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    await signingKey(env),
    new TextEncoder().encode(input)
  );
  return `${input}.${base64Url(new Uint8Array(signature))}`;
}

/**
 * What the agent Worker's identity bindings are bound to in the test. Like an `oidc_tokens` entry,
 * each has one audience: `props.audience`, or `AUDIENCE`. `props.workerId` stands in for a
 * different Worker's binding.
 */
export class WorkerIdentity extends WorkerEntrypoint<Env, { audience?: string; workerId?: string }> {
  getToken(): Promise<string> {
    const { audience = this.env.AUDIENCE, workerId = this.env.WORKER_ID } = this.ctx.props;
    return signWorkerToken(this.env, `worker:${workerId}`, audience);
  }
}

export default class CloudflareOidcStandIn extends WorkerEntrypoint<Env> {
  fetch(): Response {
    return new Response('Not found', { status: 404 });
  }

  /** A token as another Worker (or a Preview, `worker:<id>:preview:<id>`) in the account would get. */
  tokenFor(subject: string, audience: string = this.env.AUDIENCE): Promise<string> {
    return signWorkerToken(this.env, subject, audience);
  }
}

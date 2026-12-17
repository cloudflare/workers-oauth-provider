import { signEs256Jwt, toBase64Url, verifyJwt } from '../shared/jwt';

/**
 * What the platform signs, and for whom.
 *
 * A Workload Identity Provider vouches only for workloads it runs. This one runs its agents on
 * Cloudflare Workers, so an agent proves which Worker it is with the Worker's own `oidc_tokens`
 * token, which Cloudflare signs and nobody else can. The platform checks that token, looks up
 * which agents that Worker runs, and signs a Workload Authorization Grant naming one of them for
 * the authorization server the agent asked about. The agent never holds a key, and the platform's
 * key never leaves it.
 */

export interface PlatformEnv {
  /** This provider's issuer identifier: the https origin it is served at. */
  ISSUER: string;
  /**
   * Its ES256 private key, as a JWK. A secret: `wrangler secret put SIGNING_KEY`.
   *
   * Servers look a key up by its `kid` and keep the key they fetched for a while. Without a `kid`
   * the key's own thumbprint is used, so a new key always has a new ID. If you set one, change it
   * whenever you change the key, or servers go on checking new grants against the old key.
   */
  SIGNING_KEY: string;
  /** The Cloudflare account whose Workers run this platform's agents. */
  CLOUDFLARE_ACCOUNT_ID?: string;
  /**
   * Enrollment: the agents each Worker runs, by the Worker's exact subject (`worker:<id>`, as its
   * `wrangler deploy` prints). A Worker not listed gets no grant, and neither does a Preview, whose
   * subject is `worker:<id>:preview:<id>`.
   */
  AGENTS?: Record<string, EnrolledAgent[]>;
  /** Tests and local development only: Cloudflare's keys given directly, instead of fetched. */
  CLOUDFLARE_OIDC_JWKS?: { keys: JsonWebKey[] };
}

/** One agent a Worker runs. */
export interface EnrolledAgent {
  /** The agent's identifier on this platform: letters, digits, `_` and `-`. */
  agent: string;
  /** Display name. */
  nickname?: string;
}

/** Who a grant names, and the server it is for. */
export interface GrantProps extends EnrolledAgent {
  /** The authorization server's issuer identifier: the grant's audience. */
  audience: string;
  /** The Cloudflare identity the agent proved, when it proved one. */
  worker?: string;
}

interface SigningKeys {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string };
}

let cached: { source: string; keys: Promise<SigningKeys> } | undefined;

function signingKeys(env: PlatformEnv): Promise<SigningKeys> {
  if (cached?.source !== env.SIGNING_KEY) cached = { source: env.SIGNING_KEY, keys: importSigningKey(env.SIGNING_KEY) };
  return cached.keys;
}

async function importSigningKey(source: string): Promise<SigningKeys> {
  const jwk = JSON.parse(source) as JsonWebKey & { kid?: string };
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.d) throw new Error('SIGNING_KEY must be a P-256 private JWK');
  const kid = jwk.kid ?? (await thumbprint(jwk));
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  return { kid, privateKey, publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, kid, alg: 'ES256', use: 'sig' } };
}

/** A P-256 key's RFC 7638 thumbprint: the same for the same key, different for any other. */
async function thumbprint(jwk: JsonWebKey): Promise<string> {
  // The required members only, in this order, with no whitespace (RFC 7638 §3.2).
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))));
}

/** The key set authorization servers verify this platform's grants with. */
export async function publicKeys(env: PlatformEnv): Promise<{ keys: JsonWebKey[] }> {
  return { keys: [(await signingKeys(env)).publicJwk] };
}

const isHttpsUrl = (value: unknown): value is string => {
  try {
    return typeof value === 'string' && new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
};

/** Sign a Workload Authorization Grant (draft §5.1) naming one agent, valid for a minute. */
export async function issueGrant(env: PlatformEnv, props: GrantProps): Promise<string> {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(props?.agent ?? '')) throw new Error('A grant must name an agent');
  if (!isHttpsUrl(props.audience)) throw new Error('A grant must name an https audience');
  const { kid, privateKey } = await signingKeys(env);
  const iat = Math.floor(Date.now() / 1000);
  return signEs256Jwt(
    privateKey,
    { typ: 'oauth-wag+jwt', kid },
    {
      iss: env.ISSUER,
      sub: `${env.ISSUER}/agents/${props.agent}`,
      aud: [props.audience],
      iat,
      nbf: iat - 5,
      exp: iat + 60,
      jti: crypto.randomUUID(),
      agent_id: props.agent,
      platform: 'workers-demo-platform',
      ...(props.nickname ? { nickname: props.nickname } : {}),
      // Which Worker the agent runs on, as Cloudflare identified it. For the record, not for authorization.
      ...(props.worker ? { worker: props.worker } : {}),
    }
  );
}

let cloudflareKeys: { issuer: string; keys: JsonWebKey[]; expiresAt: number } | undefined;

/** Cloudflare's signing keys for one account's Workers, from the issuer's discovery document. */
async function keysFor(issuer: string, env: PlatformEnv): Promise<JsonWebKey[]> {
  if (env.CLOUDFLARE_OIDC_JWKS) return env.CLOUDFLARE_OIDC_JWKS.keys;
  if (cloudflareKeys?.issuer === issuer && cloudflareKeys.expiresAt > Date.now()) return cloudflareKeys.keys;
  const discovery = (await (await fetch(`${issuer}/.well-known/openid-configuration`)).json()) as {
    issuer?: string;
    jwks_uri?: string;
  };
  if (discovery.issuer !== issuer || !isHttpsUrl(discovery.jwks_uri)) throw new Error('Unusable discovery document');
  const { keys } = (await (await fetch(discovery.jwks_uri)).json()) as { keys: JsonWebKey[] };
  cloudflareKeys = { issuer, keys, expiresAt: Date.now() + 5 * 60_000 };
  return keys;
}

/** A grant for a Worker that proved itself, or why not. */
export type WorkerGrant =
  | { ok: true; grant: string; agent: string; worker: string }
  | { ok: false; status: 400 | 401 | 403; error: string; description: string };

const refuse = (status: 400 | 401 | 403, error: string, description: string): WorkerGrant => ({
  ok: false,
  status,
  error,
  description,
});

/**
 * Turn a Worker's Cloudflare identity into a grant for one of its agents.
 *
 * `workerToken` is the Worker's `oidc_tokens` token, minted for this platform: its audience must be
 * this platform's issuer, so a token the Worker got for any other service is of no use here, and
 * this one is of no use anywhere else.
 */
export async function grantForWorker(
  env: PlatformEnv,
  workerToken: string | null,
  request: { agent?: unknown; audience?: unknown }
): Promise<WorkerGrant> {
  if (!env.CLOUDFLARE_ACCOUNT_ID) return refuse(403, 'not_enrolled', 'This platform runs no agents on Workers');
  const issuer = `https://oidc.cloudflare.com/accounts/${env.CLOUDFLARE_ACCOUNT_ID}`;

  const verified = workerToken ? await verifyJwt(workerToken, await keysFor(issuer, env)) : null;
  if (!verified) return refuse(401, 'invalid_token', "Present the Worker's Cloudflare identity token");
  const { iss, sub, aud } = verified.claims;
  const audiences = Array.isArray(aud) ? aud : [aud];
  if (iss !== issuer || typeof sub !== 'string' || !audiences.includes(env.ISSUER)) {
    return refuse(401, 'invalid_token', 'The token is not from this account, or not for this platform');
  }

  // The exact subject: a prefix would also admit the Worker's Previews.
  const enrolled = Object.prototype.hasOwnProperty.call(env.AGENTS ?? {}, sub) ? env.AGENTS![sub] : [];
  const wanted = request.agent === undefined ? enrolled[0] : enrolled.find((entry) => entry.agent === request.agent);
  if (!wanted) return refuse(403, 'not_enrolled', 'This Worker does not run that agent');
  if (!isHttpsUrl(request.audience)) return refuse(400, 'invalid_request', 'audience must be an https URL');

  const grant = await issueGrant(env, { ...wanted, audience: request.audience, worker: sub });
  return { ok: true, grant, agent: wanted.agent, worker: sub };
}

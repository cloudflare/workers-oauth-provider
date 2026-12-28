import { afterEach, beforeEach, describe, expect, it } from 'vite-plus/test';
import {
  AuthorizationError,
  OAuthAuthorizationServer,
  type AuthRequest,
  type OAuthHelpers,
} from '../src/oauth-provider';
import { createMockEnv, type TestEnv } from './test-helpers';

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com/mcp';
const REDIRECT_URI = 'https://client.example/callback';
const SECRET = 'a-consent-cookie-secret-of-32-chars!';

let env: TestEnv;
let oauth: OAuthHelpers;

function createServer() {
  return new OAuthAuthorizationServer<TestEnv>({
    issuer: ISSUER,
    resources: [RESOURCE],
    authorizeEndpoint: '/authorize',
    tokenEndpoint: '/oauth/token',
    scopesSupported: ['read', 'write'],
  });
}

async function parsedRequest(scope = 'read'): Promise<AuthRequest> {
  const { clientId } = await oauth.createClient({
    redirectUris: [REDIRECT_URI],
    tokenEndpointAuthMethod: 'none',
  });
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    scope,
    state: 'client-state',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
    resource: RESOURCE,
  }).toString();
  return oauth.parseAuthRequest(new Request(url));
}

async function expectLocalRejection(promise: Promise<unknown>, code: string, description: RegExp) {
  const error = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown
  );
  expect(error).toBeInstanceOf(AuthorizationError);
  expect(error).toMatchObject({ code, redirectUri: undefined });
  expect((error as AuthorizationError).description).toMatch(description);
}

function requestWithRawCookie(url: string, cookieHeader: string): Request {
  const req = new Request(url);
  const headers = {
    get(name: string) {
      return name.toLowerCase() === 'cookie' ? cookieHeader : req.headers.get(name);
    },
  };
  return { url: req.url, headers } as unknown as Request;
}

function firstCookiePair(headers: Headers, prefix?: string): [string, string] {
  const raw = prefix ? headers.getSetCookie().find((c) => c.startsWith(prefix))! : headers.getSetCookie()[0];
  const pair = raw.split(';')[0];
  const eq = pair.indexOf('=');
  return [pair.slice(0, eq), pair.slice(eq + 1)];
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function toBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

async function sealTransactionRecord(handle: string, payload: Record<string, unknown>): Promise<string> {
  const hash = await sha256Hex(handle);
  const keyMaterial = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`oauth-transaction-key:${handle}`)
  );
  const aesKey = await crypto.subtle.importKey('raw', keyMaterial, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    new TextEncoder().encode(JSON.stringify(payload))
  );
  await env.OAUTH_KV.put(`transaction:${hash}`, `${toBase64url(iv)}.${toBase64url(new Uint8Array(sealed))}`);
  return hash;
}

beforeEach(() => {
  env = createMockEnv();
  oauth = createServer().getOAuthApi(env);
});
afterEach(() => {
  env.OAUTH_KV.clear();
});

const NON_RFC_WHITESPACE_PREFIXES = [
  '\u0000',
  '\u000b',
  '\u000c',
  '\r',
  '\n',
  '\u0085',
  '\u00a0',
  '\u1680',
  '\u2000',
  '\u2001',
  '\u2002',
  '\u2003',
  '\u2004',
  '\u2005',
  '\u2006',
  '\u2007',
  '\u2008',
  '\u2009',
  '\u200a',
  '\u200b',
  '\u2028',
  '\u2029',
  '\u202f',
  '\u205f',
  '\u3000',
  '\ufeff',
  '\u2000 ',
];

describe('cookie parsing hardening', () => {
  it('rejects Unicode and C0 whitespace-prefixed __Host- cookies on consent approve and deny', async () => {
    const request = await parsedRequest('read');
    const consent = await oauth.beginConsent(request);
    const [consentName, consentValue] = firstCookiePair(consent.headers);

    for (const prefix of NON_RFC_WHITESPACE_PREFIXES) {
      const forged = requestWithRawCookie(`${ISSUER}/authorize`, `${prefix}${consentName}=${consentValue}`);
      await expectLocalRejection(
        oauth.approveConsent(forged, consent.handle),
        'invalid_request',
        /not started in this browser/
      );
      await expectLocalRejection(
        oauth.denyConsent(forged, consent.handle),
        'invalid_request',
        /not started in this browser/
      );
    }

    const valid = new Request(`${ISSUER}/authorize`, {
      headers: { Cookie: `${consentName}=${consentValue}` },
    });
    expect((await oauth.approveConsent(valid, consent.handle)).request).toEqual(request);
  });

  it('rejects Unicode and C0 whitespace-prefixed __Host- cookies on upstream callbacks', async () => {
    const request = await parsedRequest('read');
    const upstream = await oauth.beginUpstream(request, { data: { codeVerifier: 'pkce' } });
    const [upstreamName, upstreamValue] = firstCookiePair(upstream.headers);
    const callbackUrl = `${ISSUER}/callback?code=c&state=${upstream.state}`;

    for (const prefix of NON_RFC_WHITESPACE_PREFIXES) {
      const forged = requestWithRawCookie(callbackUrl, `other=1; ${prefix}${upstreamName}=${upstreamValue}`);
      await expectLocalRejection(oauth.finishUpstream(forged), 'invalid_request', /not started in this browser/);
    }

    for (const prefix of ['\x0b', '\x0c', '\xa0']) {
      const realReq = new Request(callbackUrl, {
        headers: { Cookie: `other=1; ${prefix}${upstreamName}=${upstreamValue}` },
      });
      await expectLocalRejection(oauth.finishUpstream(realReq), 'invalid_request', /not started in this browser/);
    }

    const validReq = new Request(callbackUrl, {
      headers: { Cookie: `other=1; ${upstreamName}=${upstreamValue}` },
    });
    expect((await oauth.finishUpstream(validReq)).request).toEqual(request);
  });

  it('rejects Unicode whitespace-prefixed and duplicate __Host- approvals cookies', async () => {
    const request = await parsedRequest('read');
    const consent = await oauth.beginConsent(request);
    const [consentName, consentValue] = firstCookiePair(consent.headers);
    const approved = await oauth.approveConsent(
      new Request(`${ISSUER}/authorize`, { headers: { Cookie: `${consentName}=${consentValue}` } }),
      consent.handle,
      { remember: { secret: SECRET } }
    );
    const [approvalsName, approvalsValue] = firstCookiePair(approved.headers, '__Host-oauth-approvals=');

    for (const prefix of NON_RFC_WHITESPACE_PREFIXES) {
      const forged = requestWithRawCookie(`${ISSUER}/authorize`, `${prefix}${approvalsName}=${approvalsValue}`);
      expect(await oauth.isConsentRemembered(forged, request, { secret: SECRET })).toBe(false);
    }

    const duplicateSame = new Request(`${ISSUER}/authorize`, {
      headers: { Cookie: `${approvalsName}=${approvalsValue}; ${approvalsName}=${approvalsValue}` },
    });
    expect(await oauth.isConsentRemembered(duplicateSame, request, { secret: SECRET })).toBe(false);

    const duplicateConflict = new Request(`${ISSUER}/authorize`, {
      headers: { Cookie: `${approvalsName}=invalid.sig; ${approvalsName}=${approvalsValue}` },
    });
    expect(await oauth.isConsentRemembered(duplicateConflict, request, { secret: SECRET })).toBe(false);

    const valid = new Request(`${ISSUER}/authorize`, {
      headers: { Cookie: `other=1; ${approvalsName}=${approvalsValue}` },
    });
    expect(await oauth.isConsentRemembered(valid, request, { secret: SECRET })).toBe(true);
  });

  it('rejects malformed segments, name mismatches, quoted values, and any duplicate cookies', async () => {
    const request = await parsedRequest('read');
    const upstream = await oauth.beginUpstream(request);
    const [name, value] = firstCookiePair(upstream.headers);
    const wrongValue = '0'.repeat(64);
    const callbackUrl = `${ISSUER}/callback?code=c&state=${upstream.state}`;

    const badHeaders = [
      `${name} =${value}`,
      `${name}\t=${value}`,
      `${name}\u2000=${value}`,
      `${name.toUpperCase()}=${value}`,
      `__%48ost-${name.slice('__Host-'.length)}=${value}`,
      `x${name}=${value}`,
      `${name}x=${value}`,
      `${name}=`,
      `${name}=${value}=x`,
      `=${name}=${value}`,
      `${name}="${value}"`,
      `${name}= ${value}`,
      `${name}=${value}\u2000`,
      `a=1, ${name}=${value}`,
      `${name}=${wrongValue}; ${name}=${value}`,
      `${name}=${value}; ${name}=${wrongValue}`,
      `${name}=${value}; ${name}=${value}`,
      `${name}=${value}; ${name}=not-hex`,
    ];

    for (const header of badHeaders) {
      await expectLocalRejection(
        oauth.finishUpstream(requestWithRawCookie(callbackUrl, header)),
        'invalid_request',
        /not started in this browser/
      );
    }

    const withBenignNoise = requestWithRawCookie(callbackUrl, `;; baretoken; =val; foo=bar;\t ${name}=${value} \t;`);
    expect((await oauth.finishUpstream(withBenignNoise)).request).toEqual(request);
  });
});

describe('independent transaction binding secret', () => {
  it('requires the independent binding secret rather than sha256(handle) and does not consume on mismatch', async () => {
    const request = await parsedRequest('read');
    const consent = await oauth.beginConsent(request);
    const [consentName, consentValue] = firstCookiePair(consent.headers);
    const handleHash = await sha256Hex(consent.handle);
    expect(consentValue).not.toBe(handleHash);

    await expectLocalRejection(
      oauth.approveConsent(
        new Request(`${ISSUER}/authorize`, { headers: { Cookie: `${consentName}=${handleHash}` } }),
        consent.handle
      ),
      'invalid_request',
      /different browser session/
    );

    const approved = await oauth.approveConsent(
      new Request(`${ISSUER}/authorize`, { headers: { Cookie: `${consentName}=${consentValue}` } }),
      consent.handle
    );
    expect(approved.request).toEqual(request);

    const upstream = await oauth.beginUpstream(approved.request);
    const [upstreamName, upstreamValue] = firstCookiePair(upstream.headers);
    const stateHash = await sha256Hex(upstream.state);
    expect(upstreamValue).not.toBe(stateHash);

    await expectLocalRejection(
      oauth.finishUpstream(
        new Request(`${ISSUER}/callback?code=c&state=${upstream.state}`, {
          headers: { Cookie: `${upstreamName}=${stateHash}` },
        })
      ),
      'invalid_request',
      /different browser session/
    );

    const resumed = await oauth.finishUpstream(
      new Request(`${ISSUER}/callback?code=c&state=${upstream.state}`, {
        headers: { Cookie: `${upstreamName}=${upstreamValue}` },
      })
    );
    expect(resumed.request).toEqual(approved.request);
  });

  it('rejects another transaction binding secret under this transaction cookie name without consuming', async () => {
    const reqA = await parsedRequest('read');
    const reqB = await parsedRequest('write');
    const txA = await oauth.beginUpstream(reqA);
    const txB = await oauth.beginUpstream(reqB);
    const [, valueA] = firstCookiePair(txA.headers);
    const [nameB, valueB] = firstCookiePair(txB.headers);

    await expectLocalRejection(
      oauth.finishUpstream(
        new Request(`${ISSUER}/callback?code=c&state=${txB.state}`, {
          headers: { Cookie: `${nameB}=${valueA}` },
        })
      ),
      'invalid_request',
      /different browser session/
    );

    const resumed = await oauth.finishUpstream(
      new Request(`${ISSUER}/callback?code=c&state=${txB.state}`, {
        headers: { Cookie: `${nameB}=${valueB}` },
      })
    );
    expect(resumed.request).toEqual(reqB);
  });

  it('fails closed on legacy KV transaction records missing bindingHash without deleting them', async () => {
    const request = await parsedRequest('read');
    const validHandle = toBase64url(crypto.getRandomValues(new Uint8Array(32)));
    const validBinding = 'a'.repeat(64);
    const validHash = await sealTransactionRecord(validHandle, {
      kind: 'upstream',
      request,
      bindingHash: await sha256Hex(validBinding),
    });
    const validCookieName = `__Host-oauth-upstream-${validHash.slice(0, 16)}`;
    expect(
      (
        await oauth.finishUpstream(
          new Request(`${ISSUER}/callback?code=c&state=${validHandle}`, {
            headers: { Cookie: `${validCookieName}=${validBinding}` },
          })
        )
      ).request
    ).toEqual(request);

    const legacyHandle = toBase64url(crypto.getRandomValues(new Uint8Array(32)));
    const legacyHash = await sealTransactionRecord(legacyHandle, {
      kind: 'upstream',
      request,
    });
    const legacyCookieName = `__Host-oauth-upstream-${legacyHash.slice(0, 16)}`;
    await expectLocalRejection(
      oauth.finishUpstream(
        new Request(`${ISSUER}/callback?code=c&state=${legacyHandle}`, {
          headers: { Cookie: `${legacyCookieName}=${legacyHash}` },
        })
      ),
      'invalid_request',
      /expired or was already used/
    );
    expect(await env.OAUTH_KV.get(`transaction:${legacyHash}`)).not.toBeNull();
  });
});

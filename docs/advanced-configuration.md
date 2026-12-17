# Advanced configuration

This guide covers features that are useful for proxying another authorization system, changing token data during exchange, or operating the provider over time. Start with the [README](../README.md) for a minimal deployment, [MCP authorization discovery](mcp-discovery.md), and the [authorization server reference](authorization-server.md) for client registration.

## Token exchange callback

`tokenExchangeCallback` runs during authorization code and refresh token exchanges. It is useful when the Worker also acts as an OAuth client to an upstream service.

The callback receives the request's `env`, so it can reach secrets and bindings (an upstream client secret, say) while the provider itself is built once at module scope.

```ts
new OAuthProvider({
  // Other options...
  tokenExchangeCallback: async (options) => {
    if (options.grantType === 'authorization_code') {
      const upstream = await exchangeUpstream(options.props.authorizationCode);
      return {
        accessTokenProps: {
          ...options.props,
          upstreamAccessToken: upstream.access_token,
        },
        newProps: {
          ...options.props,
          upstreamRefreshToken: upstream.refresh_token,
        },
        accessTokenTTL: upstream.expires_in,
      };
    }

    if (options.grantType === 'refresh_token') {
      const upstream = await refreshUpstream(options.props.upstreamRefreshToken, options.env.UPSTREAM_CLIENT_SECRET);
      return {
        accessTokenProps: {
          ...options.props,
          upstreamAccessToken: upstream.access_token,
        },
        newProps: {
          ...options.props,
          upstreamRefreshToken: upstream.refresh_token,
        },
        accessTokenTTL: upstream.expires_in,
        // The upstream just issued a new refresh token; let this grant live as long as it does.
        refreshTokenIdleTTL: upstream.refresh_expires_in,
      };
    }
  },
});
```

The callback receives the grant type, client ID, user ID, grant ID, grant scopes, effective requested scopes, and decrypted props. It may return:

- `accessTokenProps` for the current access token.
- `newProps` for the grant and future refreshes.
- `accessTokenTTL` for the current access token.
- `refreshTokenTTL` during authorization code exchange.
- `refreshTokenIdleTTL` during refresh token exchange, to move the grant's expiry to that many seconds from now.
- `accessTokenScope` to narrow the current token.

Return nothing to keep the existing values. If `newProps` is returned without `accessTokenProps`, the current access token also uses `newProps`.

Throw `OAuthError` when an upstream failure should become an OAuth token response:

```ts
throw new OAuthError('temporarily_unavailable', {
  description: 'The upstream authorization server is rate limited',
  statusCode: 429,
  headers: { 'Retry-After': '60' },
});
```

Plain errors continue to surface as 500 responses.

## OAuth 2.0 Token Exchange

Set `allowTokenExchangeGrant: true` to enable RFC 8693. Clients can exchange an existing access token for a token with narrower scopes or a shorter lifetime. Token exchange cannot change the subject grant's registered canonical resource audience.

Application code can also call:

```ts
await env.OAUTH_PROVIDER.exchangeToken({
  subjectToken,
  scope: ['documents:read'],
  aud: 'https://mcp.example.com/mcp', // Must match the subject grant's resource
  expiresIn: 900,
});
```

The new token cannot exceed the subject token's scope ceiling or remaining lifetime. Its subject audience and any `aud` request value must resolve to the same registered resource. Subject-token failures return `invalid_request`, as RFC 8693 §2.2.2 requires.

A client must register `urn:ietf:params:oauth:grant-type:token-exchange` in its `grant_types` to use the grant at the token endpoint. A token is exchanged by the client its grant was issued to. Exchanging a token that another client obtained is rejected with `invalid_request` unless `tokenExchangeCallback` allows that specific exchange. The callback sees both parties, so the decision can be per client pair:

```ts
tokenExchangeCallback: (options) => {
  if (options.grantType === 'urn:ietf:params:oauth:grant-type:token-exchange') {
    // options.clientId is the exchanging client; options.subjectClientId issued the grant.
    const trusted = options.subjectClientId === options.clientId || DELEGATES.has(options.clientId);
    return { allowCrossClientExchange: trusted };
  }
},
```

The exchanged token is issued to the requesting client (RFC 8693): `ctx.auth.clientId` names it, and it can revoke the token. The token still belongs to the subject's grant, so revoking that grant revokes it too.

## Enterprise-managed authorization

**Experimental.** The [MCP Enterprise-Managed Authorization extension](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization) is itself young, so the `enterpriseManagedAuthorization` option and its exported types (`EmaValidationError`, trust-policy shapes) are exempt from 1.x semver: they may change in a minor release, with the change documented in the changelog. Everything else on this page is stable API.

The token endpoint accepts a validated ID-JAG assertion using the JWT bearer grant and returns an opaque, resource-bound access token.

```ts
new OAuthProvider({
  // Other options...
  resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
  enterpriseManagedAuthorization: {
    trustedIssuers: async ({ iss }) =>
      iss === 'https://idp.example.com'
        ? {
            issuer: iss,
            jwksUri: 'https://idp.example.com/.well-known/jwks.json',
            algorithms: ['RS256'],
          }
        : null,
    mapClaims: async ({ claims, requestedScope }) => ({
      userId: `enterprise-${encodeURIComponent(claims.sub)}`,
      scope: requestedScope,
      metadata: { issuer: claims.iss, subject: claims.sub },
      props: { subject: claims.sub, email: claims.email },
    }),
  },
});
```

The provider validates ID-JAG type, signature, issuer, audience, client binding, resource, timestamps, maximum lifetime, and replay identifier. The `typ` header must be `oauth-id-jag+jwt`, in any case and with or without `application/`. The audience must be the authorization server issuer as a string or a single-element array. An ID-JAG whose `iss` is that same issuer is rejected, because the ID-JAG specification (§9.3) forbids redeeming an assertion the server issued itself. Assertions containing `authorization_details` or `cnf`, or a `crit` or `b64` header, fail closed until typed authorization-detail, DPoP and JWS extension processing are implemented. Refresh tokens are not issued for this grant.

The token is bound to the resource the ID-JAG's `resource` claim names, so on an `OAuthAuthorizationServer` with several `resources` the client doesn't have to repeat it. The claim can be one URI or an array; an array is routed by the entry that names a configured resource, and needs a `resource` request parameter when it names several, even if one of them is `defaultResource`. A `resource` request parameter must name a resource the claim lists. With neither, the token gets `defaultResource`, or the request fails `invalid_target` when there is none. The claim is read only after the signature verifies, so a forged assertion learns nothing about which resources exist. Scopes are capped by the assertion's `scope` claim, when it has one, and by `scopesSupported`, so `mapClaims` can't mint a scope the server wouldn't approve interactively.

`mapClaims` receives the claims typed on `EmaIdJagClaims`: besides the required ones, the optional `email`, `tenant`, `aud_tenant`, `aud_sub`, `sub_id`, `auth_time`, `acr` and `amr`. The provider checks the types of all but `email`, which passes through as it did before. One of the checked claims with another type, such as an `amr` string instead of an array, doesn't fail the request: it is left out of the claims `mapClaims` sees, so the declared types hold, and the provider logs a warning naming the issuer and the claim (never its value). Other IdP claims pass through unchecked.

### Signing algorithms

A trusted issuer lists the algorithms it signs ID-JAGs with in `algorithms`, which defaults to `['RS256']`:

| Family                | Algorithms                            | JWKS key                                                                               |
| --------------------- | ------------------------------------- | -------------------------------------------------------------------------------------- |
| RSA PKCS #1 v1.5      | `RS256`, `RS384`, `RS512`             | `kty: "RSA"`                                                                           |
| RSA-PSS               | `PS256`                               | `kty: "RSA"`                                                                           |
| ECDSA                 | `ES256`, `ES384`                      | `kty: "EC"`, `crv` `P-256` or `P-384`                                                  |
| ML-DSA (post-quantum) | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `kty: "AKP"` with `alg` and `pub` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) |

ML-DSA needs the `webcrypto_modern_algorithms` compatibility flag, which turns on post-quantum algorithms in the Workers Web Crypto API:

```jsonc
// wrangler.jsonc
{
  "compatibility_flags": ["webcrypto_modern_algorithms"],
}
```

Without the flag, an ML-DSA assertion is rejected before any key is fetched, and `onError` reports the internal reason `alg_unavailable`. An AKP key that publishes its private `priv` seed is never used. A JWKS can be up to 128 KB, which leaves room for an IdP rolling ML-DSA keys out next to its classical ones.

When a cached key doesn't verify an assertion, because the key is missing or because the IdP rotated keys under the same `kid`, the provider refetches the JWKS once, past Cloudflare's HTTP cache. Refetches for an issuer are at least 30 seconds apart, failed ones included, so a stream of forged assertions can't turn into a stream of requests to the IdP.

### One authorization server, many enterprises

`trustedIssuers` runs on every request, so each enterprise can register its own IdP without a deploy. The resolver receives the unverified `iss` and may read it from KV or D1. Only the issuer-level trust belongs there: the issuer, its JWKS URL and algorithms. Validate a tenant-supplied `jwksUri` against your own allowlist before storing it, because the provider fetches it. Keys are cached per issuer and JWKS URL, so two tenant rows naming one issuer with different URLs never share keys.

Per-tenant policy goes in `mapClaims`, which sees the verified claims and the authenticated client. Pick the tenant there, for example by the ID-JAG's `aud_tenant` claim, which an IdP admin sets on purpose, and return `null` for a client or subject the tenant doesn't allow. `onTokenIssued` then sees the grant ID, for audit logs or an index that lets you revoke a tenant's grants with `revokeGrant` when it switches EMA off:

```ts
enterpriseManagedAuthorization: {
  trustedIssuers: async ({ iss, env }) => tenants.issuer(env, iss),
  mapClaims: async ({ claims, clientInfo, requestedScope, env }) => {
    const tenant = await tenants.find(env, claims.iss, claims.aud_tenant);
    if (!tenant?.clients.includes(clientInfo.clientId)) return null;
    return {
      userId: `ema-${tenant.id}-${await sha256Hex(claims.sub)}`,
      scope: requestedScope,
      props: { tenant: tenant.id, subject: claims.sub },
    };
  },
  onTokenIssued: async ({ userId, grantId, claims, scope, env }) => {
    await auditLog(env, { userId, grantId, issuer: claims.iss, subject: claims.sub, scope });
  },
},
```

`onTokenIssued` runs after the grant and token are stored and before the response. If it throws, the error propagates like any unexpected one, the client gets a 500, and the stored token expires unused. That includes an `OAuthError`, which arrives wrapped in an `Error` with the original as `cause`, so the client never sees a 400 for a failure it didn't cause. The response's `expires_in` counts from when the hook finishes, so a slow audit write shortens it rather than overstating it.

The grant requires client authentication by default. Set `allowPublicClients: true` only when public clients, including CIMD clients, must use it and the ID-JAG trust model is appropriate for the deployment.

### Replay protection

Each redeemed ID-JAG is recorded until its `exp` plus `clockSkewSeconds` has passed, the last moment it could still be accepted. The default replay marker uses KV and is best effort across Cloudflare locations because KV is eventually consistent: two redemptions of one assertion at about the same time in different locations can both succeed. Signature checks, short assertion lifetime, audience, resource, and client binding limit that window. Don't describe ID-JAG redemption as globally single-use with the default store.

For strict single use, set `replayStore` to a store with a single writer, such as a Durable Object. `markUsed` resolves `true` the first time it sees an assertion and `false` after; anything but `true` is treated as a replay, and a thrown error fails the request:

```ts
import { DurableObject } from 'cloudflare:workers';

export class EmaReplayGuard extends DurableObject {
  async markUsed(expiresAt: number): Promise<boolean> {
    if (await this.ctx.storage.get('used')) return false;
    await this.ctx.storage.put('used', true);
    await this.ctx.storage.setAlarm(expiresAt * 1000);
    return true;
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

// In the provider options:
enterpriseManagedAuthorization: {
  // trustedIssuers, mapClaims...
  replayStore: {
    markUsed: ({ issuer, jti, expiresAt, env }) =>
      env.EMA_REPLAY.get(env.EMA_REPLAY.idFromName(`${issuer}\n${jti}`)).markUsed(expiresAt),
  },
},
```

A Durable Object's input gate holds other requests while a storage call is in flight, so two concurrent redemptions of the same assertion can't both read "unused".

A new store starts empty and never reads the KV markers, so for a short while after you switch an assertion already redeemed under the old store can be redeemed once more. The window is the longest an assertion stays acceptable: `maxAssertionLifetimeSeconds` plus `clockSkewSeconds`, six minutes by default. To close it, have your store also refuse an assertion whose KV marker exists (the key format is in [storage-schema.md](../storage-schema.md#assertion-replay-markers)) for that long after deploying.

## Workload Authorization Grant

**Experimental.** [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/) is an early individual Internet-Draft, so the `workloadAuthorizationGrant` option and its exported types (`WagOptions`, `WagRegistration`, `WagValidationError`, …) are exempt from 1.x semver: they may change in a minor release, with the change documented in the changelog.

A Workload Authorization Grant (WAG) lets an agent get a token as itself, with no client registration and no person involved. The agent's platform signs a short-lived JWT naming one agent (`typ: oauth-wag+jwt`), and the agent sends it with the JWT bearer grant. Claude Managed Agents and Claude Tag send these. The server trusts the platform once; every agent the platform runs is then accepted on first use, subject to your policy.

```ts
new OAuthProvider({
  // Other options...
  resourceMetadata: { resource: 'https://mcp.example.com/mcp' },
  workloadAuthorizationGrant: {
    // The registrations for this issuer: usually none or one. A grant must match exactly one.
    trustedIssuers: async ({ iss, env }) => [
      // Claude Managed Agents: one issuer per customer. Keys come from its discovery document.
      ...(env.MANAGED_AGENTS_ISSUERS.split(' ').includes(iss) ? [{ issuer: iss }] : []),
      // Claude Tag: one issuer for every organization, so the tenant claim must match too.
      ...(iss === 'https://identity.anthropic.com/agents'
        ? [{ issuer: iss, tenant: { claim: 'tenant', value: env.CLAUDE_TAG_ORG_ID } }]
        : []),
    ],
    // What this agent may do: what you allow it, whatever it asks for. Return null to refuse.
    mapClaims: async ({ agent, claims, requestedScope }) => {
      const allowed = ['mcp:read']; // Your policy for this agent, by agent.issuer and agent.subject.
      return {
        scope: requestedScope.length > 0 ? requestedScope.filter((scope) => allowed.includes(scope)) : allowed,
        props: { agent: agent.subject, name: claims.nickname },
      };
    },
  },
});
```

A registration's keys come from `jwks` (a JWK Set given directly), `jwksUri`, or, when neither is set, the `jwks_uri` of `<issuer>/.well-known/openid-configuration`, whose `issuer` must match exactly; discovery documents are fetched without following redirects. Keys are never taken from the grant. Registrations accept `ES256` unless `algorithms` says otherwise.

The provider checks the `typ` (as a media type: case-insensitive, `application/` prefix optional), the signature, that the grant matches exactly one registration (an exact `iss`, plus the `tenant` claim when the registration names one), the audience (this server's issuer or its token endpoint URL, as a string or one-element array), `exp`, `iat` and `nbf` with clock skew, a maximum lifetime (600 seconds by default, Claude Tag's), the resource, and the replay identifier. `cnf` and `authorization_details` fail closed. More than one matching registration fails closed too, as the draft requires.

**Other token types.** A registration's `typ` lists the JWT `typ` values its grants may carry, compared as media types; it defaults to `['oauth-wag+jwt']`. Some issuers sign one kind of identity token for every audience and mark it otherwise, such as the Workers `oidc_tokens` binding, and, by Anthropic's sample code, Claude Tag. List what they send. The `typ` check stops another kind of JWT from the same issuer being used as a grant; without it, that rests on the audience check alone.

**Agents on Cloudflare Workers.** A Worker with an `oidc_tokens` binding whose audience is this server's issuer, on an account where the binding is enabled, gets tokens it can present here as grants, so a Workers agent needs no stored credential. Each account has its own issuer, and a token's subject is `worker:<id>`:

```ts
trustedIssuers: async ({ iss, env }) =>
  iss === `https://oidc.cloudflare.com/accounts/${env.CLOUDFLARE_ACCOUNT_ID}`
    ? // Cloudflare's discovery document lists both algorithms, and registrations accept only ES256 by default.
      [{ issuer: iss, typ: ['JWT'], algorithms: ['ES256', 'RS256'] }]
    : [],
mapClaims: async ({ agent, requestedScope, env }) =>
  // Any Worker in the account can get a token for this audience: name each one you trust, exactly.
  env.TRUSTED_WORKERS.split(' ').includes(agent.subject)
    ? { scope: requestedScope.filter((scope) => scope === 'mcp:read'), props: { worker: agent.subject } }
    : null,
```

Match subjects exactly: a Preview's subject is `worker:<id>:preview:<id>`, so a prefix match would admit every Preview.

These are identity tokens (`typ: JWT`), not Workload Authorization Grants, which is why the registration lists the `typ`; a server that follows the draft to the letter refuses them, and each Worker is one identity. To issue real grants from the same identity, put a Workload Identity Provider in front of it. [`examples/workload-agents`](../examples/workload-agents) has both: a Workers AI agent whose platform checks the Worker's Cloudflare token and signs a grant (`typ: oauth-wag+jwt`) naming the agent, and the direct path above.

**Shared issuers.** When one issuer signs for many organizations, as Claude Tag's does, a registration without `tenant` accepts every one of them. Always name the claim that identifies yours.

**What `mapClaims` gets.** `agent` is the identity to authorize: `issuer`, the matched `tenant`, `subject`, and `userId`. `claims` has every validated claim, including platform-specific ones such as Claude Managed Agents' `workspace` and `agent_id` or Claude Tag's `slack_channel_id`. Authorize on `agent`, never on `claims.nickname`, which is for display only. `requestedScope` is the `scope` parameter cut down to the grant's `scope` claim, if any; it may be empty. A grant with no `scope` claim puts no ceiling on it, so return the scopes you allow this agent rather than whatever it asked for. Throw an `OAuthError` to send a specific error, such as `invalid_scope`; returning `null` or throwing anything else sends `invalid_grant`. When `trustedIssuers` or `mapClaims` throws, `onError` gets the reason `resolver_threw` or `mapper_threw` with what was thrown as `cause`, so an outage of your own doesn't look like an untrusted issuer.

**What the token carries.** Tokens last 300 seconds unless `accessTokenTTL` (on the option or the mapper's result) says otherwise, and come with no refresh token: the platform signs a new grant instead. Whatever lifetime is set, a token ends no more than five minutes after its grant does, because the draft asks that tokens not outlive the grant by a significant period; a longer lifetime is cut down to fit. `ctx.auth.userId` is derived from the agent's issuer, tenant and subject (`wag-…`), so it is stable per agent. `ctx.auth.clientId` is the reserved value `urn:ietf:params:oauth:grant-profile:wag`: the draft gives a client no meaning, so even a request that authenticates a client records this, and no client can refresh, exchange or revoke the token through the token endpoint. A resource server can still narrow one with `OAuthHelpers.exchangeToken()`; the new token keeps the agent's user ID and the reserved client ID.

**Clients.** A WAG request may present no client at all. If it presents one, the client is authenticated as usual and a failure is refused. ID-JAG and WAG share the JWT bearer grant type; with both options set, assertions are routed by their `typ`, and an ID-JAG still needs its client.

The replay marker is the same best-effort KV marker ID-JAG uses, under its own `wag-jti:` prefix and scoped to the matched registration.

## Client registration policy

`clientRegistrationCallback` runs before a DCR client is stored. Return nothing to allow registration, or return an object to reject it:

```ts
clientRegistrationCallback: async ({ clientMetadata, request }) => {
  if (!(await registrationIsAllowed(clientMetadata, request))) {
    return {
      code: 'access_denied',
      description: 'Client registration is not permitted',
      status: 403,
    };
  }
};
```

The callback receives raw client metadata and a clone of the request whose body can still be read. If `software_statement` is present, the application is responsible for verifying it and applying its claims.

`disallowPublicClientRegistration` affects DCR only. It does not prevent administrative code from creating a public client through `OAuthHelpers.createClient()`.

## CIMD fetch errors

A client ID Metadata Document can fail because of a timeout, network error, upstream response, or invalid document. Those failures are different from a client that does not exist.

At the token endpoint, the provider keeps the wire response generic as `invalid_client`. It sends the diagnostic reason to `onError.internal` with category `client-id-metadata-document`, stable reason `metadata_resolution_failed`, the metadata URL, and the underlying message.

`OAuthHelpers.lookupClient()`, `parseAuthRequest()`, `completeAuthorization()`, and `exchangeToken()` throw the exported `CimdFetchError` when they cannot resolve a CIMD client. `lookupClient()` returns `null` only when the client does not exist:

```ts
import { CimdFetchError } from '@cloudflare/workers-oauth-provider';

try {
  const client = await env.OAUTH_PROVIDER.lookupClient(clientId);
} catch (error) {
  if (error instanceof CimdFetchError) {
    console.error(error.reason, error.metadataUrl, error.detail);
  }
  throw error;
}
```

Do not log credentials or request bodies when recording these failures.

## Custom error responses

`onError` runs whenever the provider is about to return an OAuth error. Use it for logging or monitoring:

```ts
new OAuthProvider({
  // Other options...
  onError({ code, description, status, headers, internal }) {
    console.warn({ code, description, status, headers, internal });
  },
});
```

Return a `Response` to replace the default response. Return nothing to use the provider's RFC-formatted response.

### The internal reason

Every OAuth error response the library builds — everything `onError` observes — carries `internal: { category, reason, detail? }`: the exact check that failed, which the wire response deliberately does not reveal (RFC 6749 §5.2). Bare non-OAuth responses (the credential-less `401` challenge, `404`/`405` on metadata URLs) carry no OAuth error and do not run `onError`. It exists only on the path to `onError` and is never sent to the client, so `error_description` can stay generic while logs and alerting key on stable slugs instead of matching text:

```ts
onError({ code, internal }) {
  metrics.increment(`oauth.${internal.category}.${internal.reason}`);
},
```

`category` names the subsystem (kebab-case), `reason` the failed check (snake_case); both are stable across versions — treat additions like new enum members. `detail`, when present, carries structured context such as the caught error, a CIMD fetch diagnosis, or the offending parameter name; it never carries a secret.

| Category                           | Examples of `reason`                                                                                |
| ---------------------------------- | --------------------------------------------------------------------------------------------------- |
| `token-endpoint-request`           | `method_not_allowed`, `repeated_parameter`, `grant_type_not_supported`, `grant_type_not_registered` |
| `client-authentication`            | `client_not_found`, `client_secret_mismatch`, `multiple_authentication_methods`                     |
| `client-id-metadata-document`      | `metadata_resolution_failed` and the other typed CIMD reasons                                       |
| `authorization-code-grant`         | `code_replayed`, `code_verifier_mismatch`, `redirect_uri_mismatch`, `grant_not_found`               |
| `refresh-token-grant`              | `refresh_token_mismatch`, `refresh_token_expired`, `client_mismatch`, `grant_not_found`             |
| `token-exchange-grant`             | `subject_token_invalid`, `subject_token_near_expiry`, `requested_ttl_too_short`                     |
| `enterprise-managed-authorization` | the typed EMA validator reasons (`signature_failed`, `replayed`, `aud_mismatch`, …)                 |
| `resource-indicator`               | `resource_not_configured`, `resource_grant_mismatch`, `resource_ambiguous`, `legacy_grant_unbound`  |
| `token-issuance`                   | `kv_rate_limited`, `requested_ttl_too_short`                                                        |
| `token-revocation`                 | `token_missing`                                                                                     |
| `client-registration`              | `json_malformed`, `metadata_invalid`, `callback_denied`, `payload_too_large`                        |
| `protected-resource`               | `token_not_found`, `token_expired`, `audience_mismatch`, `resolver_rejected`                        |
| `token-exchange-callback`          | `callback_error` — an `OAuthError` thrown by a deployer callback without its own `internal`         |

`OAuthError(code, options)` supports token-endpoint errors from `tokenExchangeCallback`. `ExternalTokenError(code, options)` supports protected-resource errors from `resolveExternalToken`, including `requiredScopes` for an `insufficient_scope` challenge.

Both classes accept a public `description`, `statusCode`, and response `headers`. Only the exported class intended for that callback boundary is converted. Other errors remain unexpected failures. An `OAuthError` may also set `options.internal` to give `onError` its own category and reason; without one it arrives as `{ category: 'token-exchange-callback', reason: 'callback_error', detail: error }`. An `invalid_grant` thrown from `tokenExchangeCallback` also revokes the grant the callback ran for, with its tokens: it means the grant can never work again. Use `temporarily_unavailable` for transient upstream failures (see [upstream-sign-in.md](upstream-sign-in.md#when-the-third-party-revokes-access)).

## Token and client lifetimes

| Option                  | Default           | Notes                                                                               |
| ----------------------- | ----------------- | ----------------------------------------------------------------------------------- |
| `accessTokenTTL`        | 3,600 seconds     | Must be at least 60 seconds because of KV limits                                    |
| `refreshTokenTTL`       | 2,592,000 seconds | 30 days; set to `0` to disable refresh tokens; explicit `undefined` means no expiry |
| `refreshTokenIdleTTL`   | unset             | Sliding expiry: each successful refresh moves the grant's expiry this far out       |
| `clientRegistrationTTL` | 7,776,000 seconds | 90 days for DCR clients, renewed while in use; explicit `undefined` means no expiry |

A refresh rotates the token. The newly issued token and the immediately previous token can both recover a refresh whose response was lost. Once the new token is used, the previous token is invalidated and another token is issued.

Per-token `accessTokenTTL` and `refreshTokenTTL` overrides are available through `tokenExchangeCallback`. Each lifetime a callback returns applies where it belongs and is ignored elsewhere, so one callback can return all of them for every grant type: `refreshTokenTTL` at code exchange (`0` for no refresh token, otherwise at least 60 seconds), `refreshTokenIdleTTL` on refresh. In a callback result `undefined` means not set, never no expiry.

### Sliding expiry

By default a grant's lifetime is fixed at the code exchange: it expires `refreshTokenTTL` seconds later no matter how often it is refreshed, which is the right policy when users must re-authenticate on a schedule. A Worker that proxies an upstream OAuth service usually wants the opposite: the grant should live as long as the upstream credentials it holds, and no longer.

`refreshTokenIdleTTL` makes the lifetime slide. Every successful refresh moves the grant's expiry, and the KV expiration of its record, to that many seconds after the refresh. `refreshTokenTTL` still sets a new grant's lifetime, so "30 days to start, then at least weekly" is `refreshTokenTTL: 30 * 86400` with `refreshTokenIdleTTL: 7 * 86400`. A grant that never expired keeps that status until its first refresh, after which it too idles out.

Returning `refreshTokenIdleTTL` from `tokenExchangeCallback` sets the lifetime for that one refresh and overrides the option, as in the example above. It sets rather than extends, so returning the upstream's remaining lifetime makes the grant track it exactly; return nothing when the upstream did not rotate and the option, or the fixed lifetime, applies.

The slide is committed by the same grant write that rotates the refresh token. A callback that throws fails the refresh before that write, so a failed upstream refresh never renews the downstream grant. A grant that has already expired, including one that expires while a slow callback runs, is rejected with `invalid_grant` and is not revived. If the access-token write after the grant write fails, the grant is already rotated and extended, and the client's previous refresh token is still valid to retry with; that retry slides the expiry again.

There is no built-in absolute maximum. A grant with `refreshTokenTTL: undefined` already lives indefinitely, and the callback is the place for lifetime policy: record the authorization time in `props` when the grant is created, and return a shrinking `refreshTokenIdleTTL`, or throw, once the grant is older than you allow.

## KV cleanup

KV TTLs remove expiring records automatically. `purgeExpiredData()` provides a defense-in-depth sweep for orphaned or expired grants and tokens:

```ts
const provider = new OAuthProvider({
  // Options...
});

export default {
  fetch(request, env, ctx) {
    return provider.fetch(request, env, ctx);
  },
  async scheduled(_event, env) {
    // Each run checks up to batchSize grants, then tokens, and returns where it stopped.
    const cursor = (await env.OAUTH_KV.get('purge-cursor')) ?? undefined;
    const result = await provider.purgeExpiredData(env, { batchSize: 100, cursor });
    if (result.cursor) await env.OAUTH_KV.put('purge-cursor', result.cursor);
    else await env.OAUTH_KV.delete('purge-cursor'); // done: the next run starts a new sweep
  },
};
```

The default batch size is 50. Pass each result's `cursor` to the next invocation: without it, every run starts again from the first `batchSize` grants and never reaches the rest. `result.done` is true, with no `cursor`, once the sweep has covered both key spaces.

Deleting a client through `OAuthHelpers.deleteClient()` also revokes its grants and associated tokens across users.

## Multiple protected handlers

Use `apiHandlers` when different route prefixes need different handlers:

```ts
new OAuthProvider({
  apiHandlers: {
    '/api/users/': UsersApiHandler,
    '/api/documents/': DocumentsApiHandler,
    'https://api.example.com/': ExternalApiHandler,
  },
  // Other options...
});
```

Use either `apiHandlers` or `apiRoute` plus `apiHandler`, not both. Routes can be paths or full URLs.

## Helper access outside fetch

`getOAuthApi(options, env)` returns `OAuthHelpers` for RPC methods and other Worker entrypoints that do not receive the injected `env.OAUTH_PROVIDER` value.

## External token resolution

`resolveExternalToken` accepts a bearer credential that was not issued or stored by this provider. It runs only after the internal token lookup fails, and never for a token in this provider's own `userId:grantId:secret` format: an expired or revoked token we issued is answered `invalid_token` directly, so it is never forwarded to an external validator. The credential can be an external OAuth access token, opaque API key, or personal access token (PAT).

### MCP compatibility warning

This is an advanced compatibility feature, not the normal MCP authorization flow. The MCP 2026-07-28 specification says:

- MCP clients must not send tokens other than ones issued by the MCP server's authorization server.
- MCP servers must accept only tokens intended for their own resource.
- If an MCP server calls an upstream API, it must use a separate upstream token and must not forward the token received from the MCP client.

Accepting an API key minted by an upstream API directly at the MCP endpoint therefore falls outside the MCP authorization profile. Setting `audience` in the callback applies the provider's local resource policy, but it does not change who issued the credential or make an upstream API key MCP-compliant.

Some deployments intentionally use this compatibility pattern so users can present API keys minted by an existing upstream API. `resolveExternalToken` supports that choice, including validation through a trusted upstream endpoint and passing derived identity or permissions to the protected handler. If the handler forwards the same key to access upstream application data, that is token passthrough under the MCP security guidance and must not be described as MCP-conformant.

The preferred MCP design is to issue a local, audience-bound access token for the MCP server and keep any separate upstream credential in encrypted `props`. When compatibility requires direct upstream keys, restrict validation and use to fixed upstream hosts, request the narrowest permissions possible, never log the key, do not include it in errors or metadata, and make the non-conformant trust model explicit to operators.

### Validating an upstream API key

```ts
import { ExternalTokenError, OAuthProvider } from '@cloudflare/workers-oauth-provider';

const MCP_RESOURCE = 'https://mcp.example.com/mcp';

new OAuthProvider({
  // Other options...
  resourceMetadata: { resource: MCP_RESOURCE },

  resolveExternalToken: async ({ token, request, env }) => {
    const result = await validateUpstreamApiKey(token, request, env);

    if (result.kind === 'invalid') return null;
    if (result.kind === 'insufficient_scope') {
      throw new ExternalTokenError('insufficient_scope', {
        description: 'The API key needs account:read permission',
        statusCode: 403,
        requiredScopes: ['account:read'],
      });
    }
    if (result.kind === 'rate_limited') {
      throw new ExternalTokenError('temporarily_unavailable', {
        description: 'API key validation is temporarily rate limited',
        statusCode: 429,
        headers: { 'Retry-After': result.retryAfter },
      });
    }

    return {
      props: {
        upstreamSubject: result.subject,
        permissions: result.permissions,
      },

      // An opaque key has no MCP audience claim. This is an explicit local
      // policy binding applied only after successful validation.
      audience: MCP_RESOURCE,
    };
  },
});
```

The callback can:

- Return `{ props, audience }` to authenticate. The audience is required, must be a single string, and must identify the configured canonical `resourceMetadata.resource`; scheme and host comparisons are ASCII case-insensitive and an empty path equals `/`, while port, path, query, and trailing slash are strict. An array is rejected.
- Return `null` for a generic `401 invalid_token` response.
- Throw the exported `ExternalTokenError` for an intentional structured response.

`audience` means the local protected resource where the credential is accepted. It does not mean the issuer, user, upstream API, or permissions. For an opaque key, the callback supplies this as a local policy decision after validation. Do not use an upstream API URL as the audience for requests to the Worker.

Unexpected errors, plain objects, `OAuthError`, and app-local lookalike classes are re-thrown so validator bugs remain visible as 500 responses. Existing callback behavior is unchanged unless the callback deliberately throws this package's `ExternalTokenError`.

References:

- [MCP access token handling](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-handling)
- [MCP access token privilege restriction](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#access-token-privilege-restriction)

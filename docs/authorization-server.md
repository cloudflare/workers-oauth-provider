# Authorization server reference

The authorization endpoint, client registration, tokens, resources, scopes, storage, and every option. For a runnable starting point see [`examples/split-workers`](../examples/split-workers).

## Authorization endpoint

Your `authorizeEndpoint` is application code, because user authentication and consent are application-specific. With split roles it is the `/authorize` route in your authorization server's `fetch`, using `authorizationServer.getOAuthApi(env)`; with `OAuthProvider` it lives in `defaultHandler`, using `env.OAUTH_PROVIDER`. The helpers are the same. The provider is not an identity provider.

`OAuthAuthorizationServer` advertises the endpoint at `${issuer}/authorize` and serves its token endpoint at `${issuer}/oauth/token`, under the issuer's path if it has one; set `authorizeEndpoint` or `tokenEndpoint` to use other paths. Route the authorization endpoint before calling `authorizationServer.fetch()`. `parseAuthRequest()` rejects a request that arrives anywhere but the advertised endpoint, so a route on the wrong path fails on its first request. `OAuthProvider` requires both options.

A typical flow has three steps:

1. Call `parseAuthRequest(request)` to validate the client, redirect URI, response type, resource, and PKCE restrictions.
2. Authenticate the user, show consent, and decide which scopes to grant.
3. Call `completeAuthorization()` and redirect to its returned `redirectTo` URL.

[docs/consent-page.md](consent-page.md) shows a safe consent page (what it must display, escaping client metadata, Allow and Deny) and which errors to redirect back to the client and which to render.

`parseAuthRequest()` throws an exported `AuthorizationError` for expected request validation failures. Its optional `redirectUri` is present only after the client and exact registered redirect URI have been validated. Without it, render the error locally and never redirect. With it, the application can safely construct an OAuth error redirect using the error's `code`, `description`, original `state`, and RFC 9207 `issuer`, as shown in [`examples/split-workers`](../examples/split-workers/auth-server/index.ts).

`completeAuthorization()` repeats response-type validation before writing a grant or revoking existing grants. Validation errors from reconstructed requests are also typed as `AuthorizationError`, but applications should not construct redirects from untrusted reconstructed values; the redirect context is attached only by `parseAuthRequest()`.

`completeAuthorization()` stores a new grant and, by default, revokes existing grants for the same user, client, and resource after the new grant is safely stored. A grant for another registered resource is a separate authorization and is not revoked. Set `revokeExistingGrants: false` only when the application intentionally allows concurrent grants within the same resource.

Client ID Metadata Document clients are the exception: with `clientIdMetadataDocumentEnabled` on, `revokeExistingGrants` defaults to `false` for a client_id that is an https URL with a path. That client_id is shared by every installation and connection of the client, so the user's earlier grants may belong to another device or agent that is still in use, and nothing in the request tells them apart. A hosted client uses one https callback for all of its connections, and a fixed loopback port is the same on every device. Those grants end when they expire or when the client revokes them (RFC 7009). Pass `revokeExistingGrants: true` to keep one grant per user and resource for such a client, which signs the user out of its other installations for that resource. To end some grants and keep others, use `listUserGrants()` and `revokeGrant()`.

### Authorization response issuer

RFC 9207 issuer identification is always enabled. Authorization server metadata advertises `authorization_response_iss_parameter_supported: true`, and successful authorization responses include `iss` automatically.

Error redirects carry it too. `AuthorizationError.redirectTo` is ready-made for `parseAuthRequest()` failures, and `authorizationErrorRedirect()` builds one for an error your application decides on, from a request the library validated:

```ts
const oauthRequest = await env.OAUTH_PROVIDER.parseAuthRequest(request);
// …the user declined:
return Response.redirect(authorizationErrorRedirect(oauthRequest, 'access_denied'), 302);
```

Intermediate identity-provider redirects and local HTML error pages do not need the OAuth `iss` parameter.

## Client registration

[MCP client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) defines three ways for a client to obtain a client ID. Clients that support all three prefer pre-registration, then CIMD, then DCR.

### Pre-registered clients

Use `OAuthHelpers.createClient()` to create clients through application or administrative code. These clients are stored in KV and are not subject to `clientRegistrationTTL`.

### Client ID Metadata Documents

CIMD lets a client use an HTTPS URL with a non-root path as its `client_id`. That URL serves a JSON metadata document describing the client and its redirect URIs.

Enable it in both places:

```ts
new OAuthProvider({
  // Other options...
  clientIdMetadataDocumentEnabled: true,
});
```

```jsonc
{
  "compatibility_flags": ["global_fetch_strictly_public"],
}
```

The compatibility flag prevents outbound CIMD fetches from using legacy same-zone origin routing, which is necessary for SSRF protection. The provider advertises `client_id_metadata_document_supported: true` only when both settings are present. CIMD fetches also use the `cache` option of `fetch`, which requires a compatibility date of `2024-11-11` or later (or the `cache_option_enabled` compatibility flag).

CIMD validation follows [draft-ietf-oauth-client-id-metadata-document-00](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00) — the revision pinned by the MCP 2026-07-28 authorization spec — and includes:

- An HTTPS Client Identifier URL with a path component and no userinfo, fragment, or dot path segments.
- A document `client_id` exactly matching its URL, served by that URL itself. Redirects are not followed: a URL that answers 3xx is refused, as later CIMD drafts require, because the document must come from the host its client ID names. A URL that redirects doesn't fall back to a stored copy, and deletes any.
- Non-empty `client_name` and `redirect_uris` fields, as MCP requires. Redirect URIs must use `https`, or `http` on a loopback host (`localhost`, `127.0.0.0/8`, `::1`), with no userinfo or fragment. Every authorization request is held to it, so older clients are too. A client may register, or list in its CIMD document, other redirect URIs next to a compliant one, because it signs in from several places: Cursor registers `cursor://anysphere.cursor-mcp/oauth/callback` beside its https and loopback callbacks. Those are stored, and refused whenever a request uses one. Dynamic registration, `createClient()` and `updateClient()` need at least one compliant redirect URI, and refuse any with a dangerous scheme such as `javascript:`, a fragment or userinfo; a dangerous scheme also rejects a whole CIMD document. Native apps using RFC 8252 private-use schemes (`com.example.app:/cb`) need `allowPrivateUseRedirectUris: true`; remote `http` is never accepted.
- Exact authorization-request redirect URI validation, with RFC 8252 loopback port handling.
- A 5 KB response size limit and a 10 second timeout covering both headers and body.
- Valid UTF-8 JSON object syntax and safe URI schemes for client metadata fields.
- No embedded client secrets or private or symmetric JWK material.

Validated documents are cached according to their `Cache-Control` headers, capped at 7 days. Error responses and invalid documents are never cached, and a cached document that stops validating is evicted and re-resolved from origin within the same request.

The provider also keeps the last validated copy of each document in `OAUTH_KV` (see [storage-schema.md](../storage-schema.md)), so clients stay signed in while the document's host is down. When the origin times out, fails at the network level, or answers 404, 408, 429 or 5xx, the stored copy is validated again and used in its place, and is then served from the Cache API for 60 seconds so the host isn't sent every request. The copy expires 24 hours after the last successful fetch. A 401, 403 or other 4xx, or a fresh document that fails to parse or validate, never falls back. A 410 deletes the copy, so a client owner withdrawing a document should answer 410, not 404. The 410 takes effect the next time the provider fetches the document: a copy in the Cache API is used until it expires, which is the document's own cache lifetime, or up to 60 seconds after a fallback.

`clientIdMetadataDocumentFallback` changes this. `true` is the default described above. `false` keeps no copy, so a client resolves only from its live document and the Cache API. An object shortens the copy's lifetime or limits it to clients you choose:

```ts
clientIdMetadataDocumentFallback: {
  maxAgeSeconds: 6 * 60 * 60, // default 24 hours, at least 60 seconds
  eligible: (clientId) => TRUSTED_CLIENT_IDS.has(clientId), // default: every client
},
```

An error `eligible` throws fails the client lookup, like any other failure to resolve the client. A copy already in use stays in the Cache API for up to 60 seconds after either setting changes.

CIMD token endpoint authentication is read from `token_endpoint_auth_method` and the OpenID RP Metadata Choices field `token_endpoint_auth_methods_supported`. The provider implements `none` and `private_key_jwt` for CIMD clients. A metadata document gets no registration response, so the client picks its method per request from this server's metadata, and every method both sides support stays usable:

- A document that offers only `private_key_jwt` must authenticate every token and revocation request with a signed client assertion.
- A document that offers `none` and `private_key_jwt` (ChatGPT's does) may use either. It is held to the public-client rules, so PKCE is required, and `lookupClient()` reports `tokenEndpointAuthMethod: 'none'`. An assertion it does send must be valid, and a failed assertion never falls back to `none`.
- A document that offers only `none` can't send an assertion.

With CIMD enabled and the compatibility flag set, the provider advertises `private_key_jwt` in `token_endpoint_auth_methods_supported` and `RS256` and `ES256` in `token_endpoint_auth_signing_alg_values_supported`. Only CIMD clients use it: registration and `createClient()` don't accept `private_key_jwt`.

A `private_key_jwt` client publishes its public keys in exactly one of `jwks` or an `https:` `jwks_uri` (fetched without following redirects), and may narrow the algorithm with `token_endpoint_auth_signing_alg` or `token_endpoint_auth_signing_alg_values_supported`. A document whose only method is `private_key_jwt` and whose keys or algorithms are unusable is rejected, including an inline `jwks` with no signing key for an allowed algorithm. One that also offers `none` keeps working with `none`. The token request sends `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion`. `client_id` may be omitted, because the assertion's `iss` identifies the client. The assertion ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523#section-3)) must:

- Be signed with `RS256` or `ES256` by a key in the client's JWKS, chosen by `kid`, or the only matching key when there is no `kid`.
- Have `iss` and `sub` equal to the `client_id`.
- Have `aud` set to the authorization server's issuer identifier or its token endpoint URL. An assertion typed `client-authentication+jwt` ([draft-ietf-oauth-rfc7523bis](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc7523bis/)) must name the issuer identifier alone, as a string.
- Carry an `exp` no more than an hour away and a `jti`, which makes it single-use. `nbf` and `iat` are optional. A 60 second clock skew applies.

A remote JWKS is fetched under the same `global_fetch_strictly_public` protection as the metadata document, with a 64 KB limit and a 10 second timeout. It is cached in memory for 5 minutes, so a key the client removes can verify assertions until the cache expires. An unknown `kid`, or a signature that fails against the cached key, refetches it at most once every 30 seconds. A rotated key is picked up without letting bad assertions make this server hammer the client's host. Replay markers are kept in `OAUTH_KV` under `client-assertion-jti:` (see [storage-schema.md](../storage-schema.md)). Failures return a generic `invalid_client`, and `onError.internal` carries `reason: 'client_assertion_invalid'` with the specific check in `detail.reason`.

When a CIMD document cannot be fetched or validated, the token endpoint returns a generic `invalid_client` response and reports diagnostics through `onError.internal`. `OAuthHelpers` methods that resolve a CIMD client throw the exported `CimdFetchError`, allowing applications to distinguish an upstream metadata failure from a client that does not exist. See [Advanced configuration](advanced-configuration.md#cimd-fetch-errors) for an example.

### Dynamic Client Registration

Set `clientRegistrationEndpoint` to enable RFC 7591 Dynamic Client Registration:

```ts
clientRegistrationEndpoint: '/oauth/register';
```

MCP 2026-07-28 deprecates DCR for new implementations in favor of CIMD. The endpoint remains useful for compatibility with clients that do not support CIMD.

Registration accepts the grant types the configured provider implements, dropping any unsupported requested values the way RFC 7591 §3.2.1 permits, and rejects inconsistent grant/response combinations before storage. Choice-valued `token_endpoint_auth_methods_supported` input is negotiated to one effective `token_endpoint_auth_method`; response type registration stays strict, and so does a request whose supported grant set ends up empty, which is rejected with `invalid_client_metadata` because that client could never complete a flow. Omitted metadata uses the RFC 7591 defaults: `client_secret_basic`, `grant_types: ["authorization_code"]`, and `response_types: ["code"]`. The token endpoint enforces each client's registered grant types with `unauthorized_client`; `refresh_token` is implied by `authorization_code`, and a client must register `urn:ietf:params:oauth:grant-type:token-exchange` to use token exchange.

The effective `token_endpoint_auth_method` returned by registration is enforced exactly. When both authentication metadata fields are omitted, no explicit-method marker is stored and the client may use either `client_secret_basic` or `client_secret_post`, provided the same stored secret validates. Client records written by earlier releases have no marker and receive the same compatibility. This never crosses between `none` and a secret method and does not apply to CIMD clients.

A client that authenticates with HTTP Basic may repeat its own `client_id` in the request body, as RFC 6749 §3.2.1 allows. A different `client_id`, or a `client_secret` or client assertion beside Basic, is refused with `invalid_request`.

Calling `OAuthHelpers.updateClient()` with `tokenEndpointAuthMethod` adds the marker; unrelated updates leave it unchanged.

Related options:

- `clientRegistrationTTL` controls the lifetime of dynamically registered clients. The default is 90 days. A registration still in use does not expire: once it has passed half its lifetime, the next successful token request renews it for the full TTL, so a client that keeps refreshing keeps its `client_id` while an abandoned one is cleaned up. The `client_secret_expires_at` returned at registration describes the initial lifetime; there is no channel to report a renewal, so a client that honours it re-registers on that schedule as before.
- `disallowPublicClientRegistration` takes `none` out of DCR negotiation: a client that also supports a secret method is registered with it, and a client that supports only `none` is refused (`onError` reason `public_client_forbidden`).
- `clientRegistrationCallback` can allow or reject registration based on application policy.

Clients created by `OAuthHelpers.createClient()` are not affected by the DCR TTL or public-registration restriction.

## PKCE and token lifecycle

Public clients must use PKCE with the authorization code flow, and only the S256 method is accepted, as MCP requires. Confidential clients may still omit PKCE.

The implicit grant (`response_type=token`) is not supported: OAuth 2.1 removed it, and MCP clients use the authorization code flow with PKCE.

The provider owns `tokenEndpoint`. It exchanges authorization codes for tokens, refreshes access tokens, and handles RFC 7009 revocation. Refresh tokens rotate on use. The immediately previous token remains valid until its replacement is first used, allowing a client to retry after losing a refresh response.

A grant expires `refreshTokenTTL` seconds after the code exchange (30 days by default) however often it is refreshed. Set `refreshTokenIdleTTL` to make that lifetime slide instead: each successful refresh moves the expiry to that many seconds later, so a grant lives while the client keeps using it and expires once idle. `tokenExchangeCallback` can return `refreshTokenIdleTTL` to set the lifetime for one refresh, which lets a Worker that proxies an upstream OAuth service match the lifetime of the upstream refresh token it just rotated. See [Advanced configuration](advanced-configuration.md#token-and-client-lifetimes).

## Resources and token audiences

An authorization server may register one or more protected resources. Each resource has one canonical `resourceMetadata.resource`: an absolute HTTPS URI without a fragment, with lowercase `https` and a lowercase host, and an RFC 3986-safe producer serialization. Userinfo, default ports, dot-segment paths, and an empty path before a query are rejected because `Request` would rewrite them before RFC 9728 comparison. A bare origin is the only empty-path exception; use `/` before a query. Query components are supported but discouraged by RFC 9728.

For local development, `http` is accepted for resources, `authorization_servers`, the explicit `OAuthAuthorizationServer` issuer, and absolute endpoint URLs only when the host is a loopback address (`localhost`, `127.0.0.0/8`, `::1`), so `wrangler dev` works at `http://localhost:8787`. Any other host must use `https`: Workers are always served over `https`, and OAuth 2.1 requires it. A local MCP client's loopback redirect URI is unaffected by this rule; it is governed by the RFC 8252 loopback handling described under client registration.

Every authorization grant and access token is bound to exactly one registered resource. A central authorization server can therefore issue separate Calendar and Drive tokens from one KV namespace, but it never turns those into one multi-audience bearer token. Completing a new authorization for Drive does not replace the same user and client's Calendar grant.

Conforming MCP clients are required to send `resource` in authorization and token requests. Resource selection and compatibility work as follows:

- When the authorization server has one registered resource, that sole resource is selected if an authorization request omits `resource`. This preserves existing `OAuthProvider` behavior.
- When it has multiple registered resources, an authorization request must identify exactly one of them. Set `defaultResource` on `OAuthAuthorizationServer` only when older clients that omit `resource` should be routed to a deliberate compatibility default.
- An authorization-code or refresh-token request may omit `resource`; the server inherits the resource already stored on the grant. If present, it must match that grant and cannot retarget it.
- Malformed, unknown, or multi-valued resource input returns `invalid_target` before code consumption, callbacks, refresh rotation, or storage writes.

ASCII case differences in the URI scheme and host are accepted, but port, path, trailing slash, and array cardinality remain strict. A client may also name the URL it uses at the resource when that URL adds query parameters the resource does not constrain, such as `https://mcp.example.com/mcp?mode=direct` for `https://mcp.example.com/mcp`: the protected route already accepts the resource's tokens there and points its `401` at the resource's metadata, so the authorization server maps the value to the resource (RFC 8707 §2.2). The query parameters a query-bearing resource names must be present, and when several resources cover a value the one with the most query parameters wins; a tie is rejected. Stored grant and token audiences, and `validateToken`'s resource argument, stay exact. The authorization server always stores and returns the configured lowercase scheme-and-host spelling. The token response includes the selected resource, and the access-token audience contains that resource alone.

Token exchange cannot change the resource. Both the subject-token audience and any explicit requested resource must resolve to the same registered canonical value. A token is exchanged by the client its grant was issued to unless `tokenExchangeCallback` returns `allowCrossClientExchange: true`. Internally and externally validated tokens are accepted at a protected route only when their audience matches that route's resource.

Path-aware API validation uses path-boundary prefix matching. A canonical audience for `https://example.com/mcp` covers `/mcp` and `/mcp/tools`, but not `/mcp-other`. A canonical trailing slash remains significant.

## Scopes and step-up authorization

Three places carry scopes on the wire. Two share the name `scopes_supported`, because RFC 8414 and RFC 9728 each define one, but they mean different things:

| On the wire                                      | Standard                                                                     | Means                                                                                      | Configure with                                                        |
| ------------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------- |
| Authorization server metadata `scopes_supported` | RFC 8414                                                                     | everything this authorization server can grant, across its resources                       | `OAuthAuthorizationServer` (or `OAuthProvider`) `scopesSupported`     |
| Protected resource metadata `scopes_supported`   | RFC 9728; MCP: "the minimal set of scopes necessary for basic functionality" | the scopes any access needs, so clients request them first                                 | `OAuthResourceServer` (or `OAuthProvider`) `requiredScopes`           |
| `WWW-Authenticate: Bearer … scope="…"`           | RFC 6750                                                                     | what's needed right now: the resource's baseline on a `401`, the missing scopes on a `403` | automatic on `401`; `insufficientScope(ctx.auth, scopes)` for a `403` |

With split roles the two lists live in different Workers, and the resource server never sees the authorization server's. MCP clients choose scopes from the `401` challenge or the resource's list, so keep the resource's list to the baseline and let the authorization server's list be the whole catalogue. Copying the catalogue into the resource would make every client request everything on first sign-in. `offline_access` is removed from a resource's list and challenges automatically: refresh tokens are not a resource requirement.

A request flows through them like this:

1. An unauthenticated call gets `401` with `scope="mcp:read"`, the resource's baseline.
2. The client authorizes with `scope=mcp:read`. Your `/authorize` decides what to grant: `completeAuthorization({ scope })` stores it, and `approveConsent()` accepts only scopes in `scopesSupported`. Requests are not otherwise filtered against the catalogue, so the application stays in charge. Token and refresh requests can only narrow the grant.
3. The resource sees the token's scopes as `ctx.auth.scope`. An operation that needs more answers with every scope it needs, baseline included: `insufficientScope(ctx.auth, ['mcp:read', 'mcp:write'])` gives a `403` with `error="insufficient_scope"`, `scope="mcp:read mcp:write"` and the resource's metadata URL. The client re-authorizes for those scopes. See [docs/resource-servers.md](resource-servers.md#what-the-handler-sees).

[`examples/split-workers`](../examples/split-workers) walks this whole flow, from the first `401` through a read to a write after step-up, in its end-to-end test.

Leaving a resource's `requiredScopes` unset is legitimate when your consent page, rather than the client, picks the scopes: the `401` then names none, MCP clients request none, and `/authorize` applies its own default. Either way, advertise the catalogue as `scopesSupported` so clients can discover it.

`requiredScopes` is advertised, not enforced: the handler decides whether a token is sufficient, because only it knows which scopes imply others, which MCP requires servers to account for. `requiredScopes` replaced `resourceMetadata.scopes_supported` in 1.2. The old field still works, but is deprecated: move its value to `requiredScopes`. Setting both throws at construction.

## KV storage and cleanup

Sensitive values are not stored in plaintext:

- Access tokens, refresh tokens, authorization codes, and client secrets are stored only by hash.
- `props` are encrypted with AES-GCM using key material wrapped by the corresponding secret token.
- Grant `userId` and `metadata` are not encrypted because applications use them to enumerate and revoke grants. Treat those fields as storage-visible metadata.

See [storage-schema.md](../storage-schema.md) for the complete KV layout.

By default `completeAuthorization()` revokes the user's earlier grants for the same client and resource, except for Client ID Metadata Document clients ([Authorization endpoint](#authorization-endpoint)). It finds them from KV key metadata that every grant written by 1.0 or later carries, so the cost is one `list()` per thousand grants the user has, not a read per grant. Grants written before 1.0 are read individually, 50 at a time, until a refresh rewrites them with metadata.

KV TTLs remove expiring records automatically. `purgeExpiredData()` sweeps orphaned or expired grants and tokens in resumable batches from a Cron Trigger; see [KV cleanup](advanced-configuration.md#kv-cleanup).

Deleting a client through `OAuthHelpers.deleteClient()` also revokes its grants and associated tokens across users.

## Configuration reference

The existing `OAuthProvider` combined configuration uses these options:

| Option                             | Purpose                                                                     | Default                                  |
| ---------------------------------- | --------------------------------------------------------------------------- | ---------------------------------------- |
| `apiRoute` and `apiHandler`        | Protect one or more route prefixes with one handler                         | Use these or `apiHandlers`               |
| `apiHandlers`                      | Map protected route prefixes to different handlers                          | Use this or `apiRoute` plus `apiHandler` |
| `defaultHandler`                   | Handle authorization UI and other unprotected routes                        | Required                                 |
| `authorizeEndpoint`                | Application-owned authorization and consent endpoint                        | Required                                 |
| `tokenEndpoint`                    | Provider-owned token and revocation endpoint                                | Required                                 |
| `clientRegistrationEndpoint`       | Enable RFC 7591 DCR                                                         | Disabled                                 |
| `scopesSupported`                  | Publish authorization server scopes                                         | Omitted                                  |
| `resourceMetadata.resource`        | Canonical HTTPS resource and token audience                                 | Required                                 |
| `clientIdMetadataDocumentEnabled`  | Enable CIMD lookup and advertisement                                        | `false`                                  |
| `clientIdMetadataDocumentFallback` | Last-good copy of CIMD documents: its lifetime and clients, or `false`      | Every client, 24 hours                   |
| `allowPrivateUseRedirectUris`      | Accept RFC 8252 private-use scheme redirect URIs for native apps            | `false`                                  |
| `cookiePrefix`                     | Prefix for the consent and upstream helpers' cookies (must be `__Host-…`)   | `__Host-oauth-`                          |
| `disallowPublicClientRegistration` | Reject public clients at DCR                                                | `false`                                  |
| `clientRegistrationCallback`       | Apply application policy before storing a DCR client                        | None                                     |
| `allowTokenExchangeGrant`          | Enable RFC 8693                                                             | `false`                                  |
| `tokenExchangeCallback`            | Update props, scopes, or lifetimes during token exchange                    | None                                     |
| `resolveExternalToken`             | Validate external bearer credentials (advanced)                             | None                                     |
| `enterpriseManagedAuthorization`   | Enable experimental ID-JAG grant support                                    | Disabled                                 |
| `onError`                          | Observe or replace OAuth error responses; `internal` names the failed check | Logs a warning                           |

The functional role API adds these surfaces without removing `OAuthProvider`:

| Surface                                                  | Purpose                                                                                     |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `new OAuthAuthorizationServer({ issuer, resources, … })` | Create the AS role with a canonical RFC 8414 issuer and its fixed resource registry         |
| `authorizeEndpoint`, `tokenEndpoint`                     | Optional here; default to `${issuer}/authorize` and `${issuer}/oauth/token`                 |
| `validateToken(resource, token, env)`                    | Validate an access token for one declared resource; what a resource server calls            |
| `defaultResource`                                        | Select a deliberate default for new authorization requests that omit it                     |
| `legacyGrantResource`                                    | Select the server-controlled migration target for old unbound grants                        |
| `getOAuthApi(env)`                                       | Obtain OAuth helpers for an application-owned authorization route                           |
| `new OAuthResourceServer({ … })`                         | Host one resource, in this Worker or another; `validateToken` points at the AS or a binding |

Consult the exported `OAuthProviderOptions`, `OAuthAuthorizationServerOptions`, resource-server callback interfaces, and JSDoc in [`src/oauth-provider.ts`](../src/oauth-provider.ts) for the complete typed API.

## OAuth helpers

Handlers receive `env.OAUTH_PROVIDER`, which implements `OAuthHelpers`. It can:

- Parse authorization requests and complete authorization.
- Run a consent page and a third-party sign-in redirect safely (`beginConsent()`, `approveConsent()`, `denyConsent()`, `isConsentRemembered()`, `beginUpstream()`, `finishUpstream()`).
- Look up, create, list, update, and delete clients.
- List and revoke grants for a user.
- Inspect internally issued tokens with `unwrapToken()`.
- Exchange access tokens when RFC 8693 is enabled.
- Purge expired and orphaned KV data.

`getOAuthApi(options, env)` provides the same helper API outside a fetch handler, including RPC methods and other Worker entrypoints.

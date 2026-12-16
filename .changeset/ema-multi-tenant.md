---
'@cloudflare/workers-oauth-provider': minor
---

Enterprise-Managed Authorization (experimental) is ready for a multi-tenant authorization server:

- A jwt-bearer request that omits `resource` is bound to the resource the ID-JAG names. Before, an `OAuthAuthorizationServer` with several resources answered `invalid_target` unless the client repeated it, which MCP EMA §5.1 doesn't require. An explicit `resource` still has to match the signed claim, and is required when the claim names several configured resources, even if one is `defaultResource`.
- Requested and mapped scopes are capped at `scopesSupported`, as an interactive grant's are. Before, an assertion without a `scope` claim let `mapClaims` mint any scope.
- A request that names scopes and can be granted none of them, after the assertion's `scope` claim and `scopesSupported`, fails `invalid_scope` before the assertion's replay marker is written, so the client can retry the same assertion. Before, it got a token with an empty scope.
- The JWKS cache is keyed by issuer and JWKS URL. A resolver that returns different `jwksUri` values for one issuer, such as two tenant rows, no longer shares cached keys between them.
- New `onTokenIssued(event)` runs after the grant and token are stored and before the response, with the claims, client, user ID, grant ID, resource, scope and lifetime, for audit logs or per-tenant grant indexes. A thrown error propagates, so the token is never returned; an `OAuthError` is wrapped so it can't become a 400. The response's `expires_in` leaves out the time the hook took.

Enterprise-Managed Authorization is also hardened:

- The ID-JAG's `resource` claim is read only after its signature verifies. A forged assertion sent to a server with several resources and no `defaultResource` could otherwise tell configured resources from others by getting `invalid_grant` rather than `invalid_target`.
- A redeemed assertion's replay marker lasts until `exp` plus `clockSkewSeconds`, the last moment the assertion is accepted. Before, it expired at `exp`, so an assertion could be redeemed a second time in the skew window after it.
- An assertion accepted within `clockSkewSeconds` after its `exp` now gets a token. Before, it passed validation, used up its replay marker and ran `mapClaims`, then failed `assertion_expired_after_processing`.
- An ID-JAG whose `iss` is its own audience, one this server issued itself, is rejected (ID-JAG §9.3), with internal reason `self_issued`.
- A `crit` or `b64` header, or a `kid` that is not a non-empty string, rejects the assertion. Before, a malformed `kid` was ignored.
- An `ES256` assertion verifies only with a `P-256` key. Before, a key on another curve was attempted.
- A key that fails to verify, such as one an IdP rotated under the same `kid`, now refetches the JWKS once, as a missing `kid` already did. A refetch skips Cloudflare's HTTP cache, which could otherwise return the old key set again, and this applies to `private_key_jwt` client keys too. Refetches stay at least 30 seconds apart per issuer, failed ones included, and the cache holds at most 256 issuer key sets.
- New `replayStore` option replaces the KV replay marker, for example with a Durable Object that makes redemption strictly single-use. `markUsed({ issuer, jti, expiresAt, env })` resolves `true` on first use.
- The `resource` claim may be an array of URIs, as the ID-JAG specification allows. The token is bound to the entry naming a configured resource.
- `typ` is compared case-insensitively and may carry the `application/` prefix.
- `EmaIdJagClaims` types the optional `tenant`, `aud_tenant`, `aud_sub`, `sub_id`, `auth_time`, `acr` and `amr` claims. One sent with another type no longer reaches `mapClaims`; the token is still issued, and a warning names the issuer and the claim.
- Trusted issuers can list `RS384`, `RS512`, `PS256` and `ES384`, and the post-quantum `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (RFC 9964, `AKP` keys). ML-DSA needs the `webcrypto_modern_algorithms` compatibility flag; without it an ML-DSA assertion fails with internal reason `alg_unavailable`. The default stays `['RS256']`, and the trusted-issuer JWKS limit rises from 64 KB to 128 KB for ML-DSA keys. `private_key_jwt` client authentication is unchanged.

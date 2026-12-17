/**
 * Public and internal types for the experimental Workload Authorization Grant (WAG),
 * draft-carleton-workload-authz-grant.
 */

import type { JsonWebKeySet } from '../ema/types';

// ─── Public types (deployer-facing) ───────────────────────────────────────────

/**
 * One trusted Workload Identity Provider (draft §6): the issuer whose grants this
 * authorization server accepts, where its keys come from, and, for an issuer shared
 * by many tenants, the claim that singles out one of them.
 */
export interface WagRegistration {
  /** Issuer identifier. Must equal the grant's `iss` exactly. An `https` URL. */
  issuer: string;

  /**
   * The claim that distinguishes one tenant under a shared issuer, and the value it must
   * have. A grant without the claim, or with another value, does not match this registration.
   *
   * Required in practice when one issuer serves many organizations, as Claude Tag's
   * `https://identity.anthropic.com/agents` does: without it, every organization's agents match.
   */
  tenant?: { claim: string; value: string };

  /**
   * Signing keys given directly. When neither `jwks` nor `jwksUri` is set, the keys come from the
   * `jwks_uri` in the issuer's OpenID Connect discovery document
   * (`<issuer>/.well-known/openid-configuration`), whose `issuer` must equal `issuer`.
   * Keys are never taken from the grant itself.
   */
  jwks?: JsonWebKeySet;

  /** HTTPS URL of the issuer's JWK Set. Ignored when `jwks` is set. */
  jwksUri?: string;

  /** Accepted signing algorithms. Defaults to `['ES256']`. */
  algorithms?: Array<'ES256' | 'RS256'>;

  /**
   * JWT `typ` header values this issuer's grants may carry, compared as media types. Defaults to
   * `['oauth-wag+jwt']`, the draft's.
   *
   * List others only for an issuer that signs one kind of identity token for every audience and
   * marks it otherwise, such as the Workers `oidc_tokens` binding or, by Anthropic's sample code,
   * Claude Tag. The `typ` check is what stops another kind of JWT from the same issuer being used as
   * a grant; without it, that rests on the audience check, which holds only if the issuer puts an
   * audience naming this server in nothing but tokens meant for it.
   */
  typ?: string[];
}

/** Input to `WagOptions.trustedIssuers`. */
export interface WagRegistrationResolverInput<Env = Cloudflare.Env> {
  /**
   * The grant's `iss`, read before its signature is verified. Use it only to look up
   * registrations; trust comes from the signature check that follows.
   */
  iss: string;
  /** Cloudflare Worker environment. */
  env: Env;
  /** The token request. */
  request: Request;
}

/**
 * Returns the registrations for an issuer: usually none or one, or one per tenant for a shared
 * issuer. A grant must match exactly one of them; matching several fails closed.
 *
 * **SSRF warning**: `jwksUri` and the discovery document under `issuer` are fetched by the
 * authorization server. Do not return values read from storage that tenants control without
 * checking them against your own allowlist.
 */
export type WagRegistrationResolver<Env = Cloudflare.Env> = (
  input: WagRegistrationResolverInput<Env>
) => Promise<readonly WagRegistration[] | null>;

/**
 * Claims of a validated WAG. Platform-specific claims (`workspace`, `agent_id`,
 * `slack_channel_id`, …) are kept under the index signature.
 */
export interface WagClaims {
  /** Workload Identity Provider issuer. */
  iss: string;
  /** The agent's identifier, unique within its issuer (and tenant). */
  sub: string;
  /** This authorization server, as a string or one-element array. */
  aud: string | string[];
  /** Expiry, seconds since the epoch. */
  exp: number;
  /** Issue time, seconds since the epoch. */
  iat: number;
  /** Unique grant identifier, used for replay detection. */
  jti: string;
  /** Not-before time, when present. */
  nbf?: number;
  /** Space-separated scopes the issuer asserts for this agent, when present. */
  scope?: string;
  /**
   * Display name, truncated to 64 characters. **Never use it to authorize or identify**:
   * it need not be unique and may change.
   */
  nickname?: string;
  /** Any other claim the issuer sent. Meaningful only within that issuer. */
  [claim: string]: unknown;
}

/** The identity to authorize: draft §5.1 keys an agent on its issuer, tenant and subject. */
export interface WagAgent {
  /** The grant's `iss`. */
  issuer: string;
  /** The matched registration's tenant value, when the registration names one. */
  tenant?: string;
  /** The grant's `sub`. */
  subject: string;
  /**
   * The user ID tokens for this agent carry: `wag-` and a hash of issuer, tenant and subject.
   * Stable for the agent, so `listUserGrants(agent.userId)` finds its tokens.
   */
  userId: string;
}

/** Input to `WagOptions.mapClaims`. */
export interface WagClaimsMapperInput<Env = Cloudflare.Env> {
  /** Who is asking. Authorize on this, never on `claims.nickname`. */
  agent: WagAgent;
  /** The registration the grant matched. */
  registration: WagRegistration;
  /** Every validated claim. */
  claims: WagClaims;
  /** The resource the token will be for. */
  resource: string;
  /** The requested scopes, limited to the grant's `scope` claim when it has one. May be empty. */
  requestedScope: string[];
  /** The token request. */
  request: Request;
  /** Cloudflare Worker environment. */
  env: Env;
}

/** What `WagOptions.mapClaims` returns to issue a token. */
export interface WagClaimsMapperResult {
  /** Scopes for the token, further limited to the grant's `scope` claim when it has one. */
  scope: string[];
  /** Encrypted into the token; resource handlers receive them as `ctx.props`. */
  props: unknown;
  /**
   * Stored on the grant unencrypted, for audit or an "active agents" view. Never sent to the
   * agent. Defaults to `{ workloadAuthorizationGrant: { issuer, tenant, subject } }`.
   */
  metadata?: unknown;
  /**
   * Lifetime of this token in seconds, overriding `WagOptions.accessTokenTTL`. At least 60. Cut
   * down, like that option, so the token ends within five minutes of its grant.
   */
  accessTokenTTL?: number;
}

/**
 * Decides what an agent may do. Return `null` to refuse (`invalid_grant`). Throw `OAuthError`
 * to send a specific error, such as `invalid_scope`; any other exception refuses the grant.
 */
export type WagClaimsMapper<Env = Cloudflare.Env> = (
  input: WagClaimsMapperInput<Env>
) => Promise<WagClaimsMapperResult | null>;

/**
 * Experimental support for the Workload Authorization Grant
 * (draft-carleton-workload-authz-grant): agents present a short-lived JWT, signed by a
 * Workload Identity Provider this server trusts, and get a short-lived token with no
 * client registration and no refresh token.
 *
 * Presence of this option enables the grant. Exempt from 1.x semver while the draft evolves.
 */
export interface WagOptions<Env = Cloudflare.Env> {
  /** Returns the registrations for a grant's issuer. */
  trustedIssuers: WagRegistrationResolver<Env>;

  /** Decides what each agent may do. */
  mapClaims: WagClaimsMapper<Env>;

  /** Allowed clock skew for time claims, in seconds. Defaults to 60. */
  clockSkewSeconds?: number;

  /** Longest accepted grant lifetime (`exp - iat`), in seconds. Defaults to 600. */
  maxAssertionLifetimeSeconds?: number;

  /** How long fetched keys and discovery documents are cached, in seconds. Defaults to 300. */
  jwksCacheTtlSeconds?: number;

  /**
   * Lifetime of issued access tokens, in seconds. Defaults to 300. At least 60.
   *
   * A token never outlives its grant by more than five minutes, so a longer lifetime is cut down
   * to the grant's remaining life plus five minutes. The draft asks that tokens not outlive the
   * grant by a significant period, and there is no refresh token to extend one.
   */
  accessTokenTTL?: number;
}

// ─── Internal types ───────────────────────────────────────────────────────────

/** A grant whose header, registration match, signature and claims have all been checked. */
export interface ValidatedWag {
  claims: WagClaims;
  /** Scopes from the `scope` claim, or empty. */
  assertionScopes: string[];
}

/**
 * Validation failures on the WAG path, and how they reach the wire.
 *
 * WAG reuses the ID-JAG validators wherever the checks are the same, so its error union is
 * `EmaValidationError` plus the failures only WAG has. As for ID-JAG, every assertion failure
 * reaches the client as one generic `invalid_grant`, while the specific `reason` goes to the
 * deployer's `onError` hook under the `workload-authorization-grant` category.
 */

import { emaErrorToWire, type EmaValidationError } from '../ema/result';

/** Every failure that can occur while validating a WAG token request. */
export type WagValidationError =
  | EmaValidationError
  /** The grant matched more than one registration (draft §6.1: at most one may match). */
  | { reason: 'ambiguous_registration'; iss: string; count: number }
  /** `trustedIssuers` threw. An outage of the deployer's own, not an untrusted issuer; `cause` is what it threw. */
  | { reason: 'resolver_threw'; iss: string; cause: unknown }
  /** `mapClaims` threw something other than an `OAuthError`; `cause` is what it threw. */
  | { reason: 'mapper_threw'; cause: unknown }
  /** The resolver returned a registration that is not well formed. */
  | { reason: 'invalid_registration'; iss: string }
  /** The issuer's discovery document could not be fetched or read. */
  | { reason: 'discovery_failed'; issuer: string; status?: number }
  /** The issuer's discovery document names a different issuer, or no usable `jwks_uri`. */
  | { reason: 'discovery_invalid'; issuer: string };

/** Map a WAG validation failure to its OAuth error code and description. */
export function wagErrorToWire(e: WagValidationError): ReturnType<typeof emaErrorToWire> {
  switch (e.reason) {
    case 'resolver_threw':
    case 'ambiguous_registration':
    case 'invalid_registration':
    case 'discovery_failed':
    case 'discovery_invalid':
      return { code: 'invalid_grant', message: 'Invalid assertion' };
    default:
      return emaErrorToWire(e);
  }
}

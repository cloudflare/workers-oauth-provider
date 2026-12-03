/**
 * JWK selection and ID-JAG signature verification.
 *
 * `selectJwk` is a pure picker; `verifyIdJagSignature` is the I/O-bearing
 * WebCrypto call. Both operate over an already-fetched JWKS.
 */

import { EMA_ML_DSA_JWT_ALGORITHMS, type EmaSupportedAlg } from './constants';
import { err, ok, type EmaValidationError, type Result } from './result';
import type { JsonWebKeySet, OAuthJsonWebKey } from './types';

type MlDsaAlg = (typeof EMA_ML_DSA_JWT_ALGORITHMS)[number];

function isMlDsaAlg(alg: string): alg is MlDsaAlg {
  return (EMA_ML_DSA_JWT_ALGORITHMS as readonly string[]).includes(alg);
}

/**
 * Pick a signing key from a JWKS that matches the assertion header.
 *
 * Filters by:
 *   - `kid` (if the assertion header carries one)
 *   - JWK `use === 'sig'` (when present)
 *   - JWK `key_ops` containing `verify` (when present)
 *   - JWK `alg` matching (when present; required for ML-DSA)
 *   - `kty` and, for EC, `crv` compatible with the requested `alg`
 *
 * If the assertion has a `kid`, the first matching key wins. Without a `kid`,
 * we only return a key if exactly one candidate matches — otherwise the
 * selection is ambiguous and we reject (caller may then force-refresh JWKS).
 */
export function selectJwk(
  jwks: JsonWebKeySet,
  alg: EmaSupportedAlg,
  kid: string | undefined
): Result<OAuthJsonWebKey, EmaValidationError> {
  const keys = jwks.keys ?? [];
  const matching = keys.filter((key) => {
    if (kid && key.kid !== kid) return false;
    if (key.alg && key.alg !== alg) return false;
    if (key.use && key.use !== 'sig') return false;
    if (Array.isArray(key.key_ops) && !key.key_ops.includes('verify')) return false;
    return isKeyTypeCompatible(key, alg);
  });

  if (kid) {
    const picked = matching[0];
    if (!picked) return err({ reason: 'no_matching_key', kid });
    return ok(picked);
  }

  if (matching.length !== 1) {
    return err({ reason: 'no_matching_key' });
  }

  return ok(matching[0]);
}

function isKeyTypeCompatible(key: OAuthJsonWebKey, alg: EmaSupportedAlg): boolean {
  switch (alg) {
    case 'RS256':
    case 'RS384':
    case 'RS512':
    case 'PS256':
      return key.kty === 'RSA';
    case 'ES256':
      return key.kty === 'EC' && key.crv === 'P-256';
    case 'ES384':
      return key.kty === 'EC' && key.crv === 'P-384';
    case 'ML-DSA-44':
    case 'ML-DSA-65':
    case 'ML-DSA-87':
      // RFC 9964 §3: an AKP key requires `alg` and `pub`, and a public key must not carry `priv`.
      return (
        key.kty === 'AKP' &&
        key.alg === alg &&
        typeof key.pub === 'string' &&
        key.pub.length > 0 &&
        key.priv === undefined
      );
  }
}

/**
 * Whether this runtime can verify `alg`. The classical algorithms are always available. ML-DSA
 * needs `SubtleCrypto.supports()` to report it, which on Workers takes the
 * `webcrypto_modern_algorithms` compatibility flag.
 */
export function isJwtAlgorithmAvailable(alg: EmaSupportedAlg): boolean {
  if (!isMlDsaAlg(alg)) return true;
  // Not yet in the Workers types, and absent at runtime without the flag.
  const subtleCrypto = (
    globalThis as { SubtleCrypto?: { supports?: (operation: string, algorithm: string) => boolean } }
  ).SubtleCrypto;
  if (typeof subtleCrypto?.supports !== 'function') return false;
  try {
    return subtleCrypto.supports('verify', alg) === true;
  } catch {
    return false;
  }
}

interface VerifyInput {
  alg: EmaSupportedAlg;
  jwk: OAuthJsonWebKey;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

/**
 * Verify an ID-JAG's compact-JWS signature using WebCrypto.
 *
 * Returns `false` on any WebCrypto-level failure (import or verify).
 * The caller is responsible for mapping `false` to the appropriate
 * `EmaValidationError`.
 */
export async function verifyIdJagSignature(input: VerifyInput): Promise<boolean> {
  try {
    const { importAlgorithm, verifyAlgorithm } = getJwtCryptoAlgorithms(input.alg);
    const key = await crypto.subtle.importKey('jwk', input.jwk, importAlgorithm, false, ['verify']);
    return await crypto.subtle.verify(verifyAlgorithm, key, input.signature, input.signingInput);
  } catch {
    return false;
  }
}

/**
 * Gets WebCrypto import and verify parameters for supported JOSE algorithms.
 */
function getJwtCryptoAlgorithms(alg: EmaSupportedAlg): {
  importAlgorithm: Parameters<SubtleCrypto['importKey']>[2];
  verifyAlgorithm: Parameters<SubtleCrypto['verify']>[0];
} {
  switch (alg) {
    case 'RS256':
    case 'RS384':
    case 'RS512': {
      const algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: `SHA-${alg.slice(2)}` };
      return { importAlgorithm: algorithm, verifyAlgorithm: algorithm };
    }
    case 'PS256':
      // RFC 7518 §3.5: MGF1 with the same hash, and a salt as long as the hash output.
      return {
        importAlgorithm: { name: 'RSA-PSS', hash: 'SHA-256' },
        verifyAlgorithm: { name: 'RSA-PSS', saltLength: 32 },
      };
    case 'ES256':
      return {
        importAlgorithm: { name: 'ECDSA', namedCurve: 'P-256' },
        verifyAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      };
    case 'ES384':
      return {
        importAlgorithm: { name: 'ECDSA', namedCurve: 'P-384' },
        verifyAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
      };
    case 'ML-DSA-44':
    case 'ML-DSA-65':
    case 'ML-DSA-87':
      // The WebCrypto name is the JOSE name. RFC 9964 §5 requires an empty context, the default.
      return { importAlgorithm: { name: alg }, verifyAlgorithm: { name: alg } };
  }
}

# OAuth KV Storage Schema

This document describes the schema used in the OAUTH_KV storage for the OAuth 2.0 provider library. The library uses Cloudflare Workers KV to store all OAuth-related data, including client registrations, authorization grants, and tokens.

## Overview

The OAUTH_KV namespace stores several types of objects, each with a distinct key prefix to identify the type of data. The storage leverages KV's built-in TTL (Time-To-Live) functionality for automatic expiration of short-lived data like tokens and authorization codes.

The system implements end-to-end encryption for sensitive application-specific properties (`props`) to ensure that only holders of valid tokens can access this data.

## Key Naming Conventions

All keys in the KV namespace follow a consistent pattern to make them easily identifiable:

| Prefix                  | Purpose                                      | Example                      |
| ----------------------- | -------------------------------------------- | ---------------------------- |
| `client:`               | Client registration data                     | `client:abc123`              |
| `grant:{userId}:`       | Authorization grant data                     | `grant:user123:xyz789`       |
| `token:`                | Access and refresh tokens                    | `token:ghi789`               |
| `transaction:`          | Consent and upstream sign-in transactions    | `transaction:5e88…`          |
| `enterprise-jti:`       | Used ID-JAG assertion identifiers            | `enterprise-jti:9f2c…`       |
| `client-assertion-jti:` | Used `private_key_jwt` assertion identifiers | `client-assertion-jti:4b1a…` |
| `cimd:v2:`              | Last-good Client ID Metadata Documents       | `cimd:v2:7d3e…`              |

## Data Structures

### Clients

Client records store OAuth client application information.

**Key format:** `client:{clientId}`

**Content Example:**

```json
{
  "clientId": "abc123",
  "clientSecret": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "redirectUris": ["https://app.example.com/callback"],
  "clientName": "Example App",
  "logoUri": "https://app.example.com/logo.png",
  "clientUri": "https://app.example.com",
  "policyUri": "https://app.example.com/privacy",
  "tosUri": "https://app.example.com/terms",
  "jwksUri": null,
  "i18n": {
    "client_name#ja": "サンプルアプリ",
    "tos_uri#ja": "https://app.example.com/ja/terms"
  },
  "contacts": ["dev@example.com"],
  "grantTypes": ["authorization_code", "refresh_token"],
  "responseTypes": ["code"],
  "registrationDate": 1644256123,
  "tokenEndpointAuthMethod": "client_secret_basic",
  "authMethodExplicit": true
}
```

> **Note:** The `clientSecret` is stored as a SHA-256 hash, not in plaintext. The actual secret is only returned to the client when initially created or updated, and never stored.

> **Note:** The optional `i18n` map holds RFC 7591 §2.2 internationalized variants of the human-readable metadata fields (`client_name`, `client_uri`, `logo_uri`, `tos_uri`, `policy_uri`), keyed by the raw `field#<BCP 47 language tag>` member name. Canonical (un-tagged) values remain in their own fields. URI variants are validated as absolute http(s) URLs, the same as their canonical counterparts.

> **Note:** `authMethodExplicit: true` is stored only when the client explicitly selects `tokenEndpointAuthMethod`, and is not returned by `OAuthHelpers`. When the marker is absent, confidential clients may use `client_secret_basic` or `client_secret_post` after the stored secret validates. Public (`none`), CIMD, missing or unknown methods, and secretless records do not receive this compatibility. Authentication never rewrites the client record or its TTL; setting `tokenEndpointAuthMethod` with `OAuthHelpers.updateClient()` adds the marker.

**TTL:** Dynamically registered clients (DCR) default to 90 days. Clients created via `OAuthHelpers.createClient()` have no expiration. Configurable via the `clientRegistrationTTL` option.

> **Renewal:** A record written under `clientRegistrationTTL` also stores `registrationExpiresAt`, the Unix time its KV expiration falls. After a successful, client-authenticated token endpoint request, a registration with less than half its TTL remaining is rewritten with a fresh TTL and stamp, so a client that keeps exchanging tokens does not expire from under its grants. This is at most one write per client per half TTL. Records without the stamp are never renewed: `createClient()` records, which have no TTL, and registrations written before the stamp existed, which cannot be told apart from them and so expire on their original schedule. `OAuthHelpers` never returns the stamp.

### Authorization Grants

Grant records store information about permissions a user has granted to an application, along with the authorization code (initially) and refresh token (after code exchange).

**Key format:** `grant:{userId}:{grantId}`

**Key metadata:** Since 1.0, each grant key carries KV metadata mirroring the fields a new authorization matches an existing grant on:

```json
{
  "clientId": "client_abc123",
  "resource": "https://mcp.example.com/mcp"
}
```

`completeAuthorization()` finds the grants a new authorization replaces from `list()` alone, without reading a record per grant, so its KV cost is one `list()` per thousand grants the user has rather than one `get()` per grant. Grants written before 1.0 have no key metadata and are read individually, 50 at a time; every refresh rewrites the grant with metadata. A grant whose metadata would exceed KV's 1,024-byte limit is written without it and read individually in the same way. None of these fields is secret: the record itself stores both in the clear. Keys written by 1.0 to 1.3 also carry `redirectUri`, which is no longer read.

**Content Example (during authorization):**

```json
{
  "id": "xyz789",
  "clientId": "abc123",
  "userId": "user123",
  "scope": ["document.read", "document.write"],
  "metadata": {
    "label": "My Files Access",
    "deviceInfo": "Chrome on Windows"
  },
  "encryptedProps": "AES-GCM encrypted base64-encoded string",
  "createdAt": 1644256123,
  "resource": "https://example.com/mcp",
  "authCodeId": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "authCodeWrappedKey": "base64-encoded wrapped encryption key",
  "codeChallenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  "codeChallengeMethod": "S256"
}
```

**Content Example (after code exchange):**

```json
{
  "id": "xyz789",
  "clientId": "abc123",
  "userId": "user123",
  "scope": ["document.read", "document.write"],
  "metadata": {
    "label": "My Files Access",
    "deviceInfo": "Chrome on Windows"
  },
  "encryptedProps": "AES-GCM encrypted base64-encoded string",
  "createdAt": 1644256123,
  "resource": "https://example.com/mcp",
  "authCodeId": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "authCodeConsumptionId": "kZ3v1VcW7HQOaJnESqPT2YI0fRcOErBR",
  "refreshTokenId": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "refreshTokenWrappedKey": "base64-encoded wrapped encryption key"
}
```

**Content Example (after refresh token rotation):**

```json
{
  "id": "xyz789",
  "clientId": "abc123",
  "userId": "user123",
  "scope": ["document.read", "document.write"],
  "metadata": {
    "label": "My Files Access",
    "deviceInfo": "Chrome on Windows"
  },
  "encryptedProps": "AES-GCM encrypted base64-encoded string",
  "createdAt": 1644256123,
  "resource": "https://example.com/mcp",
  "refreshTokenId": "7f2ab876c546a9e9f988ba7645af78239cfe980a4231ab38fcb895cb244a0a12",
  "refreshTokenWrappedKey": "base64-encoded wrapped encryption key",
  "previousRefreshTokenId": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  "previousRefreshTokenWrappedKey": "base64-encoded wrapped encryption key for previous token"
}
```

**TTL:**

- Initially 10 minutes (during authorization process)
- After code exchange, TTL matches the refresh token expiration (defaults to 30 days, configurable via `refreshTokenTTL`)

> **Note:** The grant record includes the hash of the authorization code initially, which is replaced by the hash of the refresh token after the code is exchanged. The record has a 10-minute TTL during authorization, which is replaced by the refresh token TTL when the code is exchanged.

> **Resource migration:** Grants written before 1.0 may have no `resource`. A combined `OAuthProvider`, or an authorization server with one registered resource, stores that sole canonical resource during the next valid code exchange or refresh. A multi-resource `OAuthAuthorizationServer` uses its server-controlled `legacyGrantResource`, when configured; it never lets the token request choose an audience for an unbound grant. A matching stored resource is inherited, while an unknown or different stored resource is rejected.

### Tokens

Token records store metadata about issued access tokens, including denormalized grant information for faster access.

**Key format:** `token:{userId}:{grantId}:{tokenId}`

**Content Example:**

```json
{
  "id": "ghi789",
  "grantId": "xyz789",
  "userId": "user123",
  "createdAt": 1644256123,
  "expiresAt": 1644259723,
  "audience": "https://example.com/mcp",
  "wrappedEncryptionKey": "base64-encoded wrapped encryption key",
  "grant": {
    "clientId": "abc123",
    "scope": ["document.read", "document.write"],
    "encryptedProps": "AES-GCM encrypted base64-encoded string"
  }
}
```

> **Note:** The token format is `{userId}:{grantId}:{random-secret}` which embeds the identifiers needed for efficient lookups. The token key format includes the user ID and grant ID to enable efficient revocation of all tokens for a specific grant. The token record contains denormalized grant information to eliminate the need for a separate grant lookup during token validation. The token also carries a wrapped encryption key that can only be unwrapped using the actual token string, allowing decryption of the encrypted props.

> **Audience safety:** Every access token issued by 1.0 carries exactly one registered canonical resource as its audience. Token exchange cannot change that audience. Persisted token types keep the field optional so old KV records can be decoded: a record with no audience is treated as bound to the server-selected migration resource (the sole resource, or `legacyGrantResource`) until it expires, a stored 0.x array is bound to the configured resource it contains, and a record whose audience belongs only to other resources is rejected. Refresh binds the grant and returns a replacement token with an explicit audience.

> **Issued client:** `grant.clientId` on a token record is the client the token was issued to. That is the grant's client, except for a token from an allowed cross-client token exchange, which records the requesting client (RFC 8693); the token still lives under the subject's grant, so revoking that grant removes it.

**TTL:** Access tokens typically have a 1 hour (3600 seconds) TTL by default

### Transactions

Short-lived records written by the consent and upstream sign-in helpers (`beginConsent()`, `beginUpstream()`), holding the authorization request between the consent page, the third-party redirect, and its callback.

**Key format:** `transaction:{sha256(handle)}`. The handle (the consent form's value, or the `state` sent to the third party) is never stored.

**Value:** `{base64url(iv)}.{base64url(ciphertext)}`: AES-GCM over the JSON record, with a key derived from the handle (`SHA-256("oauth-transaction-key:" + handle)`), so only the holder of the handle can read it. Decrypted:

```json
{
  "kind": "upstream",
  "request": {
    "responseType": "code",
    "clientId": "abc123",
    "redirectUri": "https://client.example/callback",
    "scope": ["read"],
    "state": "client-state",
    "resource": "https://mcp.example.com/mcp"
  },
  "bindingHash": "sha256 hex of the independent 256-bit binding cookie secret",
  "data": { "verifier": "deployer data, e.g. the third party's PKCE verifier" }
}
```

The browser holds a matching `__Host-` binding cookie per transaction, named `{prefix}consent-{first 16 hex of the hash}` or `{prefix}upstream-…` and holding an independent 256-bit random hex secret whose SHA-256 is sealed in `bindingHash`. Records written by 1.4.1 and earlier lack `bindingHash` and fail closed, so upgrading from 1.4.1 or earlier requires an atomic cutover rather than a mixed-version gradual rollout; in-flight authorizations restart.

**TTL:** 600 seconds. Deleted on first successful use (`approveConsent()`, `denyConsent()`, `finishUpstream()`); KV cannot make that read-then-delete atomic.

### Assertion replay markers

Markers that make a signed assertion single-use: an enterprise-managed authorization ID-JAG, or a Client ID Metadata Document client's `private_key_jwt` client assertion.

**Key format:** `enterprise-jti:{sha256(iss + "\n" + jti)}` for an ID-JAG, and `client-assertion-jti:{sha256(client_id + "\n" + jti)}` for a client assertion.

**Value:** `1`. An assertion is refused while its marker exists.

**TTL:** the assertion's remaining lifetime, at least 60 seconds (KV's minimum). A client assertion's marker also covers the 60 seconds of clock skew it is accepted for after `exp`. A client assertion may not be valid for more than an hour, which bounds its marker. KV has no compare-and-set, so two requests presenting the same assertion at once in different locations can both succeed.

### Last-good Client ID Metadata Documents

The last validated copy of each Client ID Metadata Document, used when the document's host is unavailable. Written only when `clientIdMetadataDocumentEnabled` is on, and not for clients that `clientIdMetadataDocumentFallback` excludes.

**Key format:** `cimd:v2:{sha256(client_id)}`. Hashed because a URL can exceed KV's 512-byte key limit. Copies under the earlier `cimd:{sha256(client_id)}` keys (1.4.0 and before) are never read, because they may hold a document fetched through a redirect; they expire on their own TTL.

**Value:**

```json
{
  "document": "{\"client_id\":\"https://client.example/oauth/client.json\",\"client_name\":\"Example\",...}",
  "storedAt": 1793117210
}
```

`document` is the exact text the origin served, at most 5 KB. `storedAt` is the Unix time of the write. A copy is only written after the document validates, and it is validated again before it is used.

**Writes:** after a successful origin fetch, when no copy exists, the text changed, or the copy is more than an hour old. Every data center refetches once per cache lifetime, so this keeps writes to an unchanged document to about one an hour, under KV's one write per key per second. Deleted when the origin answers 410.

**TTL:** 24 hours from the last write, or `clientIdMetadataDocumentFallback.maxAgeSeconds`; a shorter lifetime also rewrites an unchanged document once half of it has passed. A document its owner deletes keeps resolving for at most that long during an outage; answering 410 ends it the next time the provider fetches the document.

## Security Considerations

1. **Sensitive Value Storage**: No sensitive values are stored in plaintext in KV storage:
   - Access tokens and refresh tokens are stored as SHA-256 hashes
   - Client secrets are stored as SHA-256 hashes
   - Authorization codes are stored as SHA-256 hashes
   - For PKCE, only the code challenge is stored, never the code verifier
   - Application-specific properties (`props`) are encrypted using AES-GCM

   This ensures that even if the KV data is compromised, the actual sensitive values cannot be retrieved.

2. **End-to-End Encryption for Props**:
   - Each grant has its own unique AES-256 key for encrypting props
   - A constant all-zero initialization vector (IV) is used with AES-GCM encryption
   - This is cryptographically secure because each key is only used exactly once
   - Using unique keys eliminates the IV randomization requirement of AES-GCM
   - The encryption key is wrapped (encrypted) using each token as key material
   - The wrapped key can only be unwrapped by someone with the actual token
   - No backup of the encryption key is stored anywhere
   - Even system administrators cannot decrypt the props without a valid token

3. **Key Wrapping Security**:
   - Token wrapping keys are derived using HMAC-SHA256 with a static key
   - The derivation method is different from token ID generation for security separation
   - Each token type (authorization code, refresh token, access token) has its own wrapped key
   - The wrapping algorithm used is AES-KW (AES Key Wrap)

4. **Token Format**: Tokens use the format `{userId}:{grantId}:{random-secret}` which allows:
   - Direct access to token records without needing to look up grants separately
   - Verification that the token was issued for the specific grant and user
   - Enhanced security through proper validation checks

5. **TTL-based Expiration**: Access tokens automatically expire using KV's TTL feature, reducing the need for manual cleanup.

6. **Efficient Storage**:
   - Refresh tokens are stored within the grant records, eliminating redundant storage
   - Grant data is denormalized into token records for faster validation
   - Token keys include user ID and grant ID to enable efficient revocation

7. **Structured Key Design**: The key format `token:{userId}:{grantId}:{tokenId}` enables:
   - Efficient revocation of all tokens for a specific grant
   - Easy lookup of all tokens issued to a specific user
   - Clean organization of the key-value namespace

8. **Cryptographic Hash Verification**: When validating credentials, the system hashes the provided value and compares it with the stored hash, rather than comparing plaintext values.

## Example Workflow with Encrypted Props

1. A client is registered, creating a `client:{clientId}` entry with a hashed client secret.

2. A user authorizes the client, creating a `grant:{userId}:{grantId}` entry that includes:
   - The hashed authorization code in the `authCodeId` field
   - PKCE code challenge and method (if PKCE is used)
   - A new AES-256 encryption key is generated specifically for this grant
   - The `props` data is encrypted using this key with AES-GCM and a constant zero IV
   - The encryption key is wrapped using the authorization code
   - The wrapped key is stored in `authCodeWrappedKey`
   - A 10-minute TTL on the grant record

3. The client exchanges the authorization code for tokens:
   - The code is validated by comparing its hash to the one stored in the grant
   - The requesting client is validated against the grant's `clientId`
   - If PKCE was used, the code_verifier is validated against the stored code_challenge
   - The encryption key is unwrapped using the authorization code
   - The key is re-wrapped for both the access token and refresh token
   - The `authCodeId` hash is retained so a replay of the same code can be verified
     before any action is taken; the `authCodeWrappedKey` and PKCE fields are removed
     from the grant. The absence of `authCodeWrappedKey` (with `authCodeId` still set)
     marks the code as already used
   - The consumption write also stores a random `authCodeConsumptionId` marker, and the
     grant is re-read after the write: a marker that does not match the exchange's own
     means another concurrent exchange consumed the same code, and the exchange is
     rejected with the grant and its tokens revoked, like a sequential replay
   - A refresh token is generated and its hash is stored in the grant's `refreshTokenId` field
   - The wrapped key for the refresh token is stored in `refreshTokenWrappedKey`
   - The grant's TTL is removed, making it permanent
   - A new access token is generated and stored as `token:{userId}:{grantId}:{accessTokenId}`
   - The access token record includes the encrypted props, IV, and wrapped key
   - Both tokens are returned to the client

4. When the client makes API requests with the access token:
   - The system looks up the token directly using the structured key format
   - The wrapped encryption key is unwrapped using the access token
   - The props are decrypted using the unwrapped key
   - The decrypted props are made available to the API handler

5. Access tokens expire automatically after their TTL.

6. Refresh tokens expire based on the configured `refreshTokenTTL` (default: 30 days) and are stored directly in the grant.
   - For security, the provider issues a new refresh token with each refresh operation
   - It keeps track of both the current and previous tokens, along with their wrapped keys
   - When the new token is used, the previous token is invalidated, but can still be used until replaced

7. When a grant is revoked (or when `deleteClient()` is called, which cascades to all grants for that client):
   - All associated access tokens are found using the key prefix `token:{userId}:{grantId}:` and deleted
   - The grant record is deleted, which also effectively revokes the refresh token and all encrypted data

## Implementation Notes

- For high-traffic applications, consider using a caching layer in front of KV to reduce read operations on frequently accessed data.
- Monitor KV usage metrics to ensure you stay within Cloudflare's limits for your plan.
- The design uses KV's `list()` capability with key prefixes to efficiently query related data like all grants for a user, eliminating the need for separate list indexes.
- When a grant is revoked via `revokeGrant()`, associated tokens are immediately deleted. When a client is deleted via `deleteClient()`, all grants and tokens for that client are also deleted.
- The `purgeExpiredData()` method provides defense-in-depth garbage collection for orphaned grants and tokens. It is designed to be called from a scheduled handler (Cron Trigger); the caller persists the returned `cursor` between runs, for example under a key such as `purge-cursor`, which none of the provider's prefixes use.

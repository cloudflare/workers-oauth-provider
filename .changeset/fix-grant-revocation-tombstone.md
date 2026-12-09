---
"@cloudflare/workers-oauth-provider": patch
---

Enforce grant revocation finality with a bounded KV revocation tombstone across bearer token validation, authorization code exchange, and refresh token rotation, and add pre-write grant existence checks before persisting exchanged or rotated grants.

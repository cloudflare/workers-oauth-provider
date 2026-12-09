---
'@cloudflare/workers-oauth-provider': patch
---

Harden `__Host-` cookie parsing and transaction binding in `oauth-consent`:

- Strip only RFC 6265 ASCII `SP`/`HTAB` when reading `Cookie` headers (never Unicode or C0 whitespace), validate cookie value syntax, and reject duplicate matching cookies.
- Bind each consent and upstream transaction cookie to an independent 256-bit random secret stored hashed in the encrypted KV record rather than deriving the cookie value from the transaction handle. Upgrading from `<=1.4.1` requires an atomic cutover rather than a mixed-version gradual rollout, and in-flight consent or upstream authorizations started before cutover (up to 10 minutes) will need to restart.

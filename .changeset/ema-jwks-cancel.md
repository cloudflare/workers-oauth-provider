---
'@cloudflare/workers-oauth-provider': patch
---

Handle a failed stream cancel when a trusted issuer's JWKS response exceeds the size limit. The response is still refused, and the failure no longer surfaces as an unhandled promise rejection.

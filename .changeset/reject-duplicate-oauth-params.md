---
'@cloudflare/workers-oauth-provider': patch
---

Reject repeated single-valued OAuth authorization parameters in `parseAuthRequest` per RFC 6749 §3.1

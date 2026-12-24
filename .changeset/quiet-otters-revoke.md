---
"@cloudflare/workers-oauth-provider": patch
---

Do not recreate a grant that was revoked while its token was being refreshed.

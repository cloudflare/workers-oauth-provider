---
'@cloudflare/workers-oauth-provider': patch
---

Harden Client ID Metadata Document handling. Client metadata documents are now fetched without following HTTP redirects, and a client ID URL that redirects is refused. Documents cached by earlier versions are refreshed: the Cache API cache is renamed, so each client's document is fetched once more after upgrading.

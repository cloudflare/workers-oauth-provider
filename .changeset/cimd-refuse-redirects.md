---
'@cloudflare/workers-oauth-provider': patch
---

Harden Client ID Metadata Document handling. Client metadata documents and a `private_key_jwt` client's `jwks_uri` are now fetched without following HTTP redirects, and a client ID URL that redirects is refused. Documents cached or kept by earlier versions are refreshed: the Cache API cache is renamed and last-good copies use the `cimd:v2:` KV prefix, so each client's document is fetched once more after upgrading.

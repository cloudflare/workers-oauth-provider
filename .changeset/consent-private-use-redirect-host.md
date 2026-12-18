---
'@cloudflare/workers-oauth-provider': patch
---

`describeConsent()` now returns the whole redirect URI as `redirectHost` for any non-http(s) scheme. Before, a private-use URI with an authority, such as `evil://claude.ai/cb`, was shown on the consent page as `claude.ai`, though the code goes to whichever app handles `evil:`.

---
'@cloudflare/workers-oauth-provider': patch
---

Props larger than about 125 KB no longer fail with `RangeError: Maximum call stack size exceeded`. Encoding the encrypted props passed every byte as a function argument, so `completeAuthorization()` threw, and so did a `tokenExchangeCallback` that returned large `newProps` after the upstream token had already been refreshed.

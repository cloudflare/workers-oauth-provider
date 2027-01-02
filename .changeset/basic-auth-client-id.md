---
'@cloudflare/workers-oauth-provider': patch
---

Accept a token or revocation request that authenticates with HTTP Basic and repeats the same `client_id` in the body. RFC 6749 §3.2.1 lets a client identify itself with `client_id` on any token request, and released MCP Python SDK versions send it beside Basic, so they failed with `invalid_request` ("Client must not use multiple authentication methods") after dynamic registration assigned them the default `client_secret_basic`. A different `client_id`, or a `client_secret` or client assertion beside Basic, is still refused.

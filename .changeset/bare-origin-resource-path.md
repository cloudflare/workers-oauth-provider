---
'@cloudflare/workers-oauth-provider': patch
---

Accept a `resource` indicator that is a path on the origin of a bare-origin `resourceMetadata.resource`. A bare origin covers every path, so a client that sends the URL it connects to (for example `https://mcp.example.com/mcp` for `https://mcp.example.com`) is no longer refused with `invalid_target`. The grant and tokens stay bound to the configured resource.

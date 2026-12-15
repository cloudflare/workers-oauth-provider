---
'@cloudflare/workers-oauth-provider': minor
---

Add experimental support for the Workload Authorization Grant (draft-carleton-workload-authz-grant). With the new `workloadAuthorizationGrant` option, the token endpoint accepts a short-lived JWT bearer grant (`typ: oauth-wag+jwt`) signed by a Workload Identity Provider the server trusts, such as Claude Managed Agents or Claude Tag, and issues a token for the one agent it names, with no client registration and no refresh token. The token never outlives its grant by more than five minutes. Authorization server metadata advertises the `urn:ietf:params:oauth:grant-profile:wag` grant profile. The option is exempt from 1.x semver while the draft evolves. See `docs/advanced-configuration.md` and `examples/workload-agents`.

# Workload agents

An AI agent running on Cloudflare Workers calls an MCP server as itself: no API key, no client secret, no refresh token. Its model is [Workers AI](https://developers.cloudflare.com/workers-ai/). Three short-lived tokens get it there, and it stores none of them:

1. **Cloudflare vouches for the Worker.** The Worker's `oidc_tokens` binding returns a token Cloudflare signs, naming this Worker, valid for five minutes. It is an identity token for the agent's platform alone.
2. **The platform vouches for the agent.** The platform ([`demo-platform/`](demo-platform/index.ts), a Workload Identity Provider) checks that token, looks up which agents that Worker runs, and signs a [Workload Authorization Grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/) (`typ: oauth-wag+jwt`, experimental) naming one of them, valid for a minute and usable once.
3. **The authorization server issues a token.** The MCP server's authorization server, built on this library, trusts the platform once. It takes the grant with the JWT bearer grant, with no client registration, and issues a five-minute access token with no refresh token.

The same server takes everyone else too:

- **People** sign in through [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/), which protects only the authorization server's `/authorize` path. Access also decides who may give the agent tasks.
- **Agents elsewhere**: Claude Managed Agents and Claude Tag send Workload Authorization Grants; the authorization server trusts them with one registration each.
- **Servers Access protects**, such as an MCP server portal, are reached through a bridge: Access admits people and service tokens, not these grants.

Every caller gets this server's tokens, so the MCP server has one code path and reads who is calling from `ctx.props.principal`.

| Worker                                     | What it is                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`agent/`](agent/index.ts)                 | The agent. `POST /run` takes a task from a person Access signed in ([`run.ts`](agent/run.ts)); [`platform.ts`](agent/platform.ts) trades the Worker's identity for a grant; [`agent.ts`](agent/agent.ts) discovers the MCP server's authorization server, trades the grant there for an access token, and runs a tool-calling loop on Workers AI ([`workers-ai.ts`](agent/workers-ai.ts)). It acts as itself; the person is recorded only as who asked. |
| [`auth-server/`](auth-server/index.ts)     | `OAuthAuthorizationServer`. `workloadAuthorizationGrant` ([`policy.ts`](auth-server/policy.ts)) trusts the agents' platform, Claude Managed Agents customers and a Claude Tag organization, and can take an account's Workers directly; `/authorize` verifies the `Cf-Access-Jwt-Assertion` Access adds ([`shared/access.ts`](shared/access.ts)).                                                                                                       |
| [`mcp-server/`](mcp-server/index.ts)       | `OAuthResourceServer` for `https://mcp.example.com/mcp`: a `whoami` tool, a `write_note` tool that needs `mcp:write`, and `GET` for platforms that call plain HTTPS APIs.                                                                                                                                                                                                                                                                               |
| [`demo-platform/`](demo-platform/index.ts) | The agents' platform: a Workload Identity Provider. `POST /grants` takes a Worker's Cloudflare identity token and returns a grant for an agent that Worker is enrolled for ([`grants.ts`](demo-platform/grants.ts)); it also serves the discovery document and keys authorization servers fetch.                                                                                                                                                        |
| [`console/`](console/index.ts)             | Optional: a page behind Access that drives the demo live. It runs agents, tries three attacks that must be refused (a replayed grant, a grant for another server, a grant rewritten to name another agent), changes each agent's policy, and shows the MCP server's call log.                                                                                                                                                                           |
| [`access-bridge/`](access-bridge/index.ts) | Lets agents reach an MCP server behind Access: it accepts their tokens, applies a per-agent tool rule, and forwards with one Access service token only it holds.                                                                                                                                                                                                                                                                                        |

```
Person ─ Access ─► agent ── Workers AI
                     │ 1. Worker identity token (Cloudflare signs)
                     ├──────────────────────────► demo-platform
                     │ 2. Workload Authorization Grant ◄──┘
                     ▼
Person ─ Access ─► auth-server ─ 3. token ─► mcp-server         ctx.props.principal: person | agent
Claude agents ── WAG ─┘                 └──► access-bridge ─ service token ─► Access ─► upstream MCP
```

## Run it

```bash
npx vitest run examples/workload-agents --reporter=verbose
```

[`e2e.test.ts`](e2e.test.ts) runs every Worker in workerd. Local development has no `oidc_tokens` binding, no Workers AI and no Access, so the test brings stand-ins: [`e2e/cloudflare-oidc.ts`](e2e/cloudflare-oidc.ts) signs Worker identity tokens with the claims Cloudflare's carry (the platform and every other Worker are the real ones), [`e2e/agent.ts`](e2e/agent.ts) runs the real agent with a scripted model, and [`e2e/access-protected-upstream.ts`](e2e/access-protected-upstream.ts) refuses anything without the bridge's service token. [`workers-ai.test.ts`](workers-ai.test.ts) checks the Workers AI adapter against both reply shapes.

```
✓ an AI agent on Cloudflare Workers > does a task a person gave it through Access, calling the MCP server as itself
✓ an AI agent on Cloudflare Workers > refuses a task from someone Access did not sign in
✓ an AI agent on Cloudflare Workers > finds an authorization server that accepts workload grants, as the agent does
✓ an AI agent on Cloudflare Workers > gets short-lived tokens with no refresh token
✓ an AI agent on Cloudflare Workers > lets in only the Workers the policy names, and none of their Previews
✓ an AI agent on Cloudflare Workers > refuses an identity token meant for another server, or used twice
✓ an AI agent on Cloudflare Workers > lets only the Workers the policy names write
✓ people through Access > refuses /authorize when Access did not sign the person in
✓ people through Access > gives a person Access signed in a token, and the MCP server sees who
✓ the Access bridge > forwards the agent to the Access-protected server with its service token, naming the agent
✓ the Access bridge > applies its per-agent rule before forwarding
✓ the Access bridge > refuses a token issued for another resource
```

## Deploy it

Set your hostnames in each Worker's routes and vars (`AUTH_ISSUER`, `RESOURCES`, `RESOURCE`, `MCP_URL`, `ISSUER`, `PLATFORM_URL`, `GRANT_AUDIENCE`, and the agent's `oidc_tokens` audience), delete the `alias` lines, `npm install @cloudflare/workers-oauth-provider`, and create a KV namespace for `auth-server`. Deploy `demo-platform` and `auth-server` first, then `mcp-server`, then `agent`.

**The Worker's identity.** `agent/wrangler.jsonc` gives the Worker an `oidc_tokens` binding whose audience is its platform, `https://platform.example.com`. The binding needs Wrangler 4.169.0 or later and an account it is enabled on; a deploy to one where it isn't is refused with code 10023. `wrangler deploy` prints the Worker's issuer and subject:

```
OIDC tokens for this Worker:
  Issuer:  https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>
  Subject: worker:<WORKER_ID>
```

**The platform.** Give `demo-platform` a `SIGNING_KEY` secret (an ES256 private JWK; leave out `kid`, or change it whenever you change the key), set `CLOUDFLARE_ACCOUNT_ID`, and enroll the Worker in `AGENTS` under that exact subject, with the agents it runs. Any Worker in the account can get a Cloudflare token for any audience it names, so the exact subject is what tells this Worker from the rest; never match by prefix, which would also admit its [Previews](https://developers.cloudflare.com/workers/previews/). A Worker may run several agents, each with its own name in its grants: list them in `AGENTS`, and name the extra ones in the agent's `MORE_AGENTS`.

**The authorization server.** Add the platform's issuer to `PLATFORM_ISSUERS` on `auth-server`: that one line is all the server is told about the platform, and every agent it names is then accepted on first use. An agent's subject is `<platform issuer>/agents/<name>`; put the issuer and subject in `WRITER_AGENTS` to let it write, or in `BLOCKED_AGENTS` to refuse it (a subject is only unique within its issuer, so the policy names agents by both).

**Without a platform.** A Worker can present its Cloudflare token to the authorization server directly: set the `oidc_tokens` audience to `https://auth.example.com`, leave `PLATFORM_URL` unset, and on `auth-server` set `CLOUDFLARE_ACCOUNT_ID` and list the Worker's subject in `CLOUDFLARE_WORKER_SUBJECTS`. This has one hop fewer, but that token is an identity token (`typ: JWT`), not a Workload Authorization Grant: this server takes it because its registration for Cloudflare's issuer lists that `typ`, and a server that follows the draft to the letter refuses it. Each Worker is also exactly one identity.

**If `oidc_tokens` isn't enabled on your account**, bind the agent's `IDENTITY` to the platform's `AgentIdentity` entrypoint instead, and leave `PLATFORM_URL` unset:

```jsonc
"services": [{ "binding": "IDENTITY", "service": "wag-demo-platform", "entrypoint": "AgentIdentity",
               "props": { "agent": "my-agent", "audience": "https://auth.example.com" } }]
```

The grants are the same, but the platform then takes the agent's name from the binding rather than from a token Cloudflare signed, so any Worker in the account could claim any agent.

**Accounts that require Access protection** block any hostname without an Access application (error 1050). Give the public hosts (the authorization server, the MCP server, `demo-platform`) an application with a Bypass policy; the more specific `/authorize` application still applies there.

**Who may give it tasks.** Add a self-hosted Access application for `agent.example.com` and set `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` on `agent`. Then:

```bash
cloudflared access curl https://agent.example.com/run -X POST -H 'Content-Type: application/json' --data '{"task":"Check who you are on the MCP server, then leave a note that you checked in."}'
```

The reply has the agent's answer and every tool call it made. `MODEL` picks the Workers AI model, any with function calling.

**People, through Access.** Add a self-hosted application for `auth.example.com` with the path `authorize`, and set `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` on `auth-server`. Leave `/oauth/*` and `/.well-known/*` outside Access: clients and agents call them without an Access session. Access says who the person is; `/authorize` then shows a consent page ([`consent.ts`](auth-server/consent.ts), after [docs/consent-page.md](../../docs/consent-page.md)) naming the client, where access will be sent and the scopes, and issues nothing until the person approves.

**Claude Managed Agents** (private beta, [by request](https://claude.com/form/workload-authorization-grants)). Add each customer's issuer URL (`https://identity.anthropic.com/issuers/iss_…`) to `MANAGED_AGENTS_ISSUERS`, and optionally a workspace to `MANAGED_AGENTS_WORKSPACE`. Give the agent `https://mcp.example.com/mcp` with a workload authorization grant credential, as [Anthropic's guide](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants) describes.

**Claude Tag** (public beta). Set `CLAUDE_TAG_ORG_ID` to your organization ID (`org_…`). Under Federated agent access, connect an authorization server with token endpoint `https://auth.example.com/oauth/token`, issuer URL `https://auth.example.com`, resource `https://mcp.example.com/mcp` and allowed host `mcp.example.com`, as [Anthropic's guide](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server) describes. Anthropic does not document Claude Tag's JWT `typ`, so the registration accepts `oauth-wag+jwt` and `JWT`; if grants are still refused with `invalid_typ` in `onError`, its `got` names the value to add.

**The Access bridge.** Create an Access service token, admit it with a Service Auth policy on the upstream's Access application (for an MCP server portal, also on each linked server's application, with "Require user auth" off), and set `ACCESS_CLIENT_ID` and `ACCESS_CLIENT_SECRET` as secrets on `access-bridge`. Set `UPSTREAM_URL` and `TOOL_RULES`, and add `https://bridge.example.com/mcp` as the agent's `MCP_URL` to use it. The bridge fails closed ([`rules.ts`](access-bridge/rules.ts)): it forwards one JSON-RPC message per request, `tools/call` only for the tools the caller's rule names, and no other method that reads from the upstream (resources, prompts), and it never passes Access's session cookie back to a caller. What the bridge costs: one shared secret remains (in this Worker, not in every agent), per-agent rules live here rather than in Access policies, and Access's logs show the service token, so per-agent attribution is in this Worker's logs.

# AI agents with WAG

WAG is live in Claude today (public beta in Claude Tag, private beta in Claude Managed Agents) and is described in an
individual Internet-Draft at the IETF. With it, an AI agent on a platform reaches your servers **as an identity of its
own**: no key, password or token to store, and nobody's account. Claude Managed Agents and Claude Tag are such
platforms today; any platform that signs Workload Authorization Grants can be registered the same way. ShellSetu plugs it into what you already run:

- **your relay** is the authorization server: it trusts the platforms you register, maps each of their agents to an
  agent of yours, and holds it to your agent policy;
- **your CA** (Vault, OpenBao, step-ca, or the relay's own) signs the agent's certificate, for one account of its own;
- **your servers** trust that CA as they already do for people;
- **your logs and SIEM** see every token, certificate and tool call, by agent.

```mermaid
flowchart LR
  platform["Agent platform<br/>(such as Claude Managed Agents, Claude Tag)"] -- "grant" --> relay["Your relay<br/>(authorization server)"]
  relay -- "access token" --> platform
  platform -- "MCP + token" --> mcp["shellsetu mcp serve --http"]
  mcp -- "same token" --> relay
  relay -- "agent's principal" --> ca["Your CA"]
  mcp -- "SSH through the relay" --> sshd["Your servers"]
```

## What it gives you

- **No secret to store or rotate.** The platform signs a short grant for each agent; the relay answers with a token
  of its own that lives minutes, for one service.
- **An identity per agent.** Each agent is `wag:<name>` in logs, events, limits and the certificate's key ID, and logs
  in as one account of its own (for example `agent-deploy`), never a person's.
- **Your policy, twice.** `AGENT_TARGETS` bounds every agent; each agent's mapping narrows it to its own servers.
- **The relay still carries only SSH.** The MCP service is a service of its own, from the same `shellsetu` binary.

## Set it up

1. **The relay**: agent access, `WAG_ACCESS=on`, a signing key, and `WAG_CONFIG` with the platform you trust and your
   agents. See [Turn WAG on at the relay](../GUIDE.md#turn-wag-on-at-the-relay).
2. **Your CA**: nothing for the relay's own CA; a role (Vault, OpenBao) or a provisioner (step-ca) of the agents' own,
   with recipes tested against the real software. See [Agents' certificates](../GUIDE.md#agents-certificates).
3. **The MCP service**: `shellsetu mcp serve --http` on a host of its own, with TLS. See
   [The remote MCP service](../GUIDE.md#the-remote-mcp-service).
4. **The platform**: [Claude Managed Agents](../GUIDE.md#claude-managed-agents) (a `wag` credential in a vault) or
   [Claude Tag](../GUIDE.md#claude-tag) (an authorization server connection).

[A worked example](../GUIDE.md#a-worked-example) goes from nothing to an agent running a command, and is checked by
the test suite; [Troubleshooting WAG](../GUIDE.md#troubleshooting-wag) lists every refusal and log line.

## How it differs from the other agents

| | `shellsetu mcp` with a person's sign-in | The agent app (`OIDC_AGENT_CLIENT_ID`) | WAG |
| --- | --- | --- | --- |
| Who it is | the person | the person's agent | the platform's agent, mapped to one of yours |
| Where it runs | the person's machine | the person's machine | the agent's platform |
| Credential | the person's sign-in | the agent app's sign-in | a grant signed by the platform, exchanged at the relay |
| Certificate | none: it logs in with a key the person gives it | none: a key the person gives it | one principal of the agent's own, signed by your CA |

See [Security model](../how-it-works/security-model.md#ai-agents-with-wag) for what is trusted, what is never
forwarded, and the limits.

## Through wag-gateway

Where a [wag-gateway](https://cb-sigma.github.io/wag-gateway/) is the authorization server for many services, the relay
can take its tokens instead of minting its own (`WAG_ACCESS=gateway`, exclusive): the gateway's agents and people are
mapped to the relay's own, with the same policy and certificate paths, and the MCP service points its clients at the
gateway (`--gateway`). See [WAG through wag-gateway](../GUIDE.md#wag-through-wag-gateway).

## Agents acting for a person

For a client that acts **for a person of yours** rather than as an agent of its own, the relay also takes ID-JAG: an
identity assertion your identity provider signs for the person and the client, which authenticates itself. See
[Agents acting for a person (ID-JAG)](../GUIDE.md#agents-acting-for-a-person-id-jag). Clients always
authenticate (a key, or a secret kept as a bounded Argon2id hash and with at most 4 checks at once); every failure
answers the same `client authentication failed`, and the access token never outlives the person's assertion.

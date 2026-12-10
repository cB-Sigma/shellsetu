# Upgrading

## The relay

1. **Read the release notes** on the [GitHub releases](https://github.com/cb-sigma/shellsetu/releases) page.
2. **Change the image tag** (`ghcr.io/cb-sigma/shellsetu:X.Y.Z`) and roll it out as you would any deployment.
3. **Read the startup log.** A setting that the new version reads differently, or a part set up incompletely, is
   logged; an incomplete part makes the relay refuse everything (503 `misconfigured`) rather than fall back to the
   trial.

What happens to people during the change:

- **Running sessions end** with the old process (close code 1001, reported as `RELAY_SHUTDOWN`), and the page
  reconnects them by itself when the service is back. A password session asks for the password again.
- **A page opened before the deploy** keeps working. If it needs a file of the old build that is gone, it shows
  "ShellSetu was updated — reload to continue" with a Reload button, and never reloads by itself, since open
  terminals would end with it.
- **Certificates** signed by the old process stay valid until they expire, but the new process has not seen them: a
  session that logs in with one is reported without `certificateVerified` until the page renews it.
- **Tickets** waiting in the old process are lost; the page asks for a new one.

## What stays stable

- **The access service API** grows only by optional fields and operations. A service written against 1.0.0 needs no
  change for any later version, as long as it ignores fields it does not know. See the version history in
  [ACCESS_SERVICE.md](../ACCESS_SERVICE.md#not-built-yet).
- **The log lines** are a contract: messages and fields keep their names and meanings; new fields may be added
  ([LOGS.md](../LOGS.md)).
- **Webhook events** carry `"v": 1`; a change that could break a receiver gets a new version, new fields do not.
- **Deep links**: `open` and `kind` and their matching rules are stable.

## The command-line client

Download the new release's archive and replace the binary ([install](../terminal-and-agents/cli.md#install)). Stored
sign-ins and trusted host keys stay in the configuration directory.

## Notes for specific changes

These come from the guide; check the release notes for your versions.

- **0.2.0.** Everything new (WAG agents, the remote MCP service, ID-JAG, gateway mode, the external policy) is off
  by default. With Vault or OpenBao, the page now signs through Vault itself only when the relay answers 503
  `issuer_unavailable`. A chosen port is refused for now (503) when either address family of a known server's name
  fails to resolve. See the [changelog](https://github.com/cb-sigma/shellsetu/blob/main/CHANGELOG.md).

- **Agents.** A relay with agent access in its code refuses `shellsetu mcp` (403 `agent_access_off`) until you set
  `AGENT_ACCESS=on` and `AGENT_TARGETS`. Then, since the relay signs no certificate for agents, `shellsetu mcp` needs
  `--identity <key>`, and where the relay has an agent app, `shellsetu login --agent` first. At Entra ID the agent
  app's tokens need the `acct` optional claim, and a guest's CLI token (`acct` not `0`, or an `idp` from another
  tenant) is refused. The page is unchanged. See [AI agents](../terminal-and-agents/ai-agents.md).
- **Ports.** Since access service API 1.5.0, servers may be on ports other than 22; since 1.6.0 people may choose a
  port for a listed server, which is on for everyone. An access service should refuse, in `POST /sessions`, a session
  whose host and dialled port are another of its servers. See
  [Write an access service](../byo/access-service.md#post-sessions).

## Rotating keys and tokens

| What | How |
| --- | --- |
| The built-in CA key | add the new public key to `TrustedUserCAKeys` beside the old one, switch the relay, remove the old one after `LOCAL_CA_TTL` |
| A cloud KMS key | trust the new public key on the servers first, then change `LOCAL_CA_KEY` |
| `ACCESS_API_TOKEN` | change it on both sides and restart the relay (it reads it at startup only) |
| `NETBIRD_API_TOKEN` | create a new token before the old one expires, set it, restart |
| `EVENTS_WEBHOOK_SECRET` | change it on both sides; events signed with the old secret are refused by a receiver with the new one meanwhile |
| Vault's TLS CA | update `VAULT_CA_CERT` and restart |

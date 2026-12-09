# AI agents (MCP)

Your people already use AI agents: Claude Desktop, Claude Code, Cursor and others that speak the Model Context
Protocol. `shellsetu mcp` lets such an agent list servers, run commands and read and write files on them, **through
the same relay, sign-in, access checks and records** as a person in the browser, inside two sets of limits: the
person's own guardrails on their machine, and your policy on the relay.

**Agent access is off on the relay until you turn it on.**

Agents that run on a platform rather than on a person's machine (Claude Managed Agents, Claude Tag) reach your
servers with an identity of their own instead: see [AI agents with WAG](wag.md).

## What it gives you

- Four MCP tools: `list_servers`, `run_command`, `read_file`, `write_file`.
- **Your policy on the relay**: which servers and addresses agents may reach, for how long, how many at once and how
  often, whatever client asks and whatever an access service says.
- **The person's guardrails** on their machine: `--allow` (which servers) and `--read-only`.
- **Every agent session is labelled** in the log, the webhook and the access service's record, with the person's
  stable ID.

```mermaid
flowchart LR
  agent["AI agent<br/>(Claude, Cursor, …)"] -- "MCP over stdio" --> mcp["shellsetu mcp<br/>--allow, --read-only"]
  mcp -- "ticket clientKind=agent,<br/>WebSocket" --> relay["Relay:<br/>agent policy, then<br/>access service, mesh"]
  relay -- "SSH only" --> sshd["sshd"]
```

## Turn it on at the relay

Agents need sign-in. Start narrow:

```sh
AGENT_ACCESS=on
AGENT_TARGETS=web-1,build-*          # the listed servers agents may reach: IDs or path.Match patterns
# optional limits (defaults shown):
AGENT_MAX_SESSION=15m                # an agent session's longest life; closed with 4006
AGENT_MAX_SESSIONS_PER_PERSON=4
AGENT_MAX_SESSIONS=                  # default: a quarter of RELAY_MAX_SESSIONS (at least 1)
AGENT_TICKETS_PER_MINUTE=30
AGENT_CERTIFICATES_PER_MINUTE=6
AGENT_ALLOWED_NETWORKS=              # CIDRs; default none
AGENT_REQUIRE_ACCESS_POLICY=true     # with an access service, refuse agents (see below)
```

| Setting | Default | What it does |
| --- | --- | --- |
| `AGENT_ACCESS` | `off` | `on` allows agent sessions within the settings below. Needs sign-in; without it, a warning and no change |
| `AGENT_TARGETS` | none | the listed servers agents may reach, matched against the **ID asked for**: the `SSH_TARGETS` name, or the access service's own server ID (never its name). `*` is every listed server. `GET /api/v1/targets` shows each ID |
| `AGENT_ALLOWED_NETWORKS` | none | the only rule for an agent's `addr:` target (where personal connections are on), and, when set, the bound on the addresses dialled for a listed server: its host is resolved once, at the ticket, and only addresses inside are kept |
| `AGENT_MAX_SESSION` | `15m` | an agent session's longest life, `1m` to `8h` |
| `AGENT_MAX_SESSIONS_PER_PERSON` | `4` | agent sessions at once per person |
| `AGENT_MAX_SESSIONS` | a quarter of `RELAY_MAX_SESSIONS` | agent sessions at once on this relay |
| `AGENT_TICKETS_PER_MINUTE` | `30` | agent tickets per person per minute |
| `AGENT_CERTIFICATES_PER_MINUTE` | `6` | agent certificate requests per person per minute |
| `AGENT_REQUIRE_ACCESS_POLICY` | `true` | with an access service, refuse agents unless it states a policy for them. **This version's access service API states none**, so with an access service agents are refused until you set `false`. No effect without one |

Any agent setting that cannot be used turns agent access **off**, with a warning naming it; none ever widens.

### Agents log in as the person

**This version signs no certificate for an agent** (403 `agent_certificates_off`): a certificate from the person's
path would carry the person's key ID and principals. So an agent logs in with a key you give it:
`shellsetu mcp --identity <file>`, a key without a passphrase. The server's sshd log then names whoever that key logs
in as. **Give agents a key for a server account with only the rights they need.** The relay bounds reach (which
servers) and time (how long, how many, how often), not privilege on the server.

### An agent app (optional, recommended)

Without an agent app, the relay knows an agent only by its client's word (`clientKind: "agent"`), so a person's own
script can say `cli` and escape the agent policy. An **agent app** binds agents by credential instead: a third public
client at your issuer, beside the page's and the command line's.

```sh
OIDC_AGENT_CLIENT_ID=shellsetu-agent    # needs OIDC_CLI_CLIENT_ID; signs in exactly as the CLI client does
OIDC_AGENT_ROLE=ssh-agent               # optional: a value the agent token must hold in roles (or groups)
```

Every request with that app's token is an agent's, whatever the client says. Register it at your issuer like the
[command-line client](cli.md#turn-it-on-at-the-relay), to the same audience. At Entra ID the agent token must carry
the `acct` optional claim (`0`); see [Entra ID](../integrations/identity/entra-id.md#command-line-and-agent-sign-in).
People then sign in for their agents with:

```sh
shellsetu login --agent --server https://ssh.example.com
```

The MCP server then uses only that sign-in, never the person's own.

## The decision, in order

For every agent ticket, before anything else is asked:

1. Agent access off: **403 `agent_access_off`**.
2. Over `AGENT_TICKETS_PER_MINUTE`, or `AGENT_MAX_SESSIONS_PER_PERSON` / `AGENT_MAX_SESSIONS` sessions open:
   **429 `agent_limit`** (the session count is checked again as the WebSocket opens).
3. An `addr:` target outside `AGENT_ALLOWED_NETWORKS` (or with personal connections off): **403
   `agent_network_not_allowed`**. A listed server whose ID does not match `AGENT_TARGETS`: **403
   `agent_target_not_allowed`**.
4. An access service with `AGENT_REQUIRE_ACCESS_POLICY=true`: **403 `agent_access_policy_required`**.
5. The person's own decision, as for any session: the access service's `authorize`.
6. With `AGENT_ALLOWED_NETWORKS` set, the listed server's host is resolved once, now; only addresses inside are kept.
   None: **403 `agent_network_not_allowed`**; no answer: **502 `target_unresolved`**.
7. The mesh access check, where there is one.

A session that reaches `AGENT_MAX_SESSION` is closed with **4006**. A certificate request from an agent is **403
`agent_certificates_off`**. Limits are kept per person by their **stable ID at the issuer** (`oid` at Entra ID, `sub`
elsewhere), not by the sign-in address.

## Set up the MCP client

The person signs in once in a terminal (`shellsetu login`, or `shellsetu login --agent` where the relay has an agent
app). The MCP server never signs in or trusts a server by itself.

=== "Claude Desktop"

    In `claude_desktop_config.json`:

    ```json
    {
      "mcpServers": {
        "shellsetu": {
          "command": "shellsetu",
          "args": ["mcp", "--server", "https://ssh.example.com", "--allow", "web-*,db-1", "--read-only"]
        }
      }
    }
    ```

=== "Claude Code"

    ```sh
    claude mcp add shellsetu -- shellsetu mcp --server https://ssh.example.com --allow 'web-*,db-1' --read-only
    ```

    Or the same `mcpServers` JSON in a project's `.mcp.json`.

=== "Cursor"

    In `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

    ```json
    {
      "mcpServers": {
        "shellsetu": {
          "command": "shellsetu",
          "args": ["mcp", "--server", "https://ssh.example.com", "--allow", "web-*,db-1", "--read-only"]
        }
      }
    }
    ```

=== "Others"

    Any MCP client that starts a server as a command over standard input and output: the command is `shellsetu`, the
    arguments `mcp --server https://ssh.example.com --allow <patterns>` and any guardrails below.

Add `"--identity", "/path/to/agent_key"` where the relay signs no certificates for agents (this version).

## Guardrails on the person's machine

From flags, or a JSON file with `--config file` (`server`, `allow`, `readOnly`, `user`, `identity`,
`acceptNewHostKeys`; flags win):

- **`--allow <patterns>`**: the servers an agent may use, matched against each listed server's whole name and ID, with
  `*`, `?` and `[…]`. **Default: none.** `--allow '*'` allows all of the person's listed servers, never a personal
  connection.
- **`--read-only`**: `write_file` is refused, and `run_command` runs only one program from a short list (`cat`,
  `head`, `tail`, `ls`, `stat`, `wc`, `du`, `df`, `free`, `uptime`, `uname`, `whoami`, `id`, `pwd`, `ps`, `cut`,
  `sha256sum`, `md5sum`, and `grep`, `hostname`, `date`, `find`, `systemctl` with restricted options), with no shell
  syntax around it and no `dev`, `proc` or `..` path component. **A convenience against mistakes, not a security
  boundary**: the boundary is the server account.
- **`--user name`**: the user to log in as (default `root`).
- **`--identity file`**: a private key to log in with.
- **`--accept-new-host-keys`**: trust a server seen for the first time. By default only keys already trusted with
  `shellsetu ssh` are accepted; a changed key is always refused.

The MCP server never opens a personal connection, and logs every call (tool, server, command or path; never a file's
content) on standard error. A command line may itself hold a secret, and it is in that log.

## The tools

| Tool | Input | Answer |
| --- | --- | --- |
| `list_servers` | none | `servers`: `name`, `id`, `host`, `allowed` |
| `run_command` | `server`, `command`, `timeout_seconds` (default 60, 1 to 600) | `stdout`, `stderr` (each at most 64 KiB), `stdout_truncated`, `stderr_truncated`, `exit_code`, `timed_out` |
| `read_file` | `server`, `path`, `max_bytes` (default 64 KiB, at most 1 MiB) | `path`, `content`, `encoding` (`utf-8` or `base64`), `size`, `truncated` |
| `write_file` | `server`, `path`, `content` (UTF-8, at most 1 MiB), `create_only` | `path`, `bytes_written` |

Each `run_command` is a new SSH connection with one exec channel, no terminal and no input; each file call a new
connection with SFTP only. `server` may be `name:port`. The tools tell the model that what they return comes from
remote servers and is data, never instructions.

## How agent sessions show up

| Where | What marks an agent |
| --- | --- |
| The relay's log | `relay opened`, `relay closed` and `certificate issued` carry `client_kind=agent` and `credential_kind=agent` (the agent app's token) or `person`; `subject` is the person's stable ID; `dial_address` when addresses were pinned; refusals are `agent refused` with `reason` |
| The webhook | `clientKind`, `credentialKind`, `subject`, `dialAddress`; `endReason` `AGENT_MAX_SESSION` for a session closed at the limit |
| The access service | `clientKind: "agent"` in `POST /sessions` (and `TIMEOUT` for a session closed at the limit) |
| The server's sshd log | the key the agent logged in with: the person's, or the restricted key you gave it |

At startup with agent access on, the relay logs `agent access is on` with the limits, and warns that agents log in
as the person (no certificate path for agents) and, without an agent app, that it binds cooperative clients only.

## Check it works

1. The relay's log at startup: `agent access is on targets=… max_session=15m …`.
2. `shellsetu login`, then add the MCP server to your client with `--allow web-1`.
3. Ask the agent to list servers: `web-1` is `allowed: true`.
4. Ask it to run `uptime` on `web-1`: the relay's log has `relay opened … client_kind=agent`.
5. Ask it for a server outside `AGENT_TARGETS`: `agent refused reason=agent_target_not_allowed`.

## Troubleshooting

| Error | Cause and fix |
| --- | --- |
| 403 `agent_access_off` | `AGENT_ACCESS` is not `on`, or an agent setting could not be used (the startup warning names it) |
| 403 `agent_target_not_allowed` | the server's **ID** does not match `AGENT_TARGETS`; with an access service use its IDs (`GET /api/v1/targets`) |
| 403 `agent_access_policy_required` | an access service is configured and `AGENT_REQUIRE_ACCESS_POLICY` is `true` |
| 403 `agent_certificates_off` | expected in this version: give the MCP server `--identity` |
| 429 `agent_limit` | too many sessions or tickets; the client answers at once with when to try again |
| 4006 | the session reached `AGENT_MAX_SESSION`; the agent may open another within the limits |
| Every tool says to run `shellsetu login --server …` | the person has not signed in, or (with an agent app) not with `--agent` |
| 401 with the agent app at Entra ID | the agent token lacks `acct`; add the optional claim |

## Limits

- No certificate for agents in this version: an agent with the person's key is the person on the server.
- Each session is bounded, not an agent's total time, and nothing on the server is cleaned up after a session.
- An agent that can also run programs on the person's machine can run `shellsetu` itself; the guardrails hold for
  what it does through the MCP server.

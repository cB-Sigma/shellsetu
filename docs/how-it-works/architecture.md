# Architecture

One repository, one image, one process. A Go server serves a React app and relays bytes; the SSH client itself is Go
compiled to WebAssembly and runs **in the page**. The same client, built as a native binary, is the `shellsetu`
command-line client and its MCP server for AI agents.

```mermaid
flowchart LR
  subgraph client["Client side"]
    direction TB
    ui["React UI"]
    wasm["ssh.wasm<br/>SSH + SFTP client,<br/>holds the key"]
    ui --- wasm
    cli["shellsetu<br/>(CLI, native)"]
    mcp["shellsetu mcp<br/>(MCP server for agents)"]
  end
  subgraph relay["ShellSetu relay (one Go process)"]
    direction TB
    web["Web app files,<br/>/api/v1/config"]
    api["Tickets, certificates,<br/>host list"]
    gate["Relay + SSH gate:<br/>copies bytes"]
  end
  subgraph systems["Your systems (each optional)"]
    idp["OIDC provider"]
    ca["Vault · OpenBao ·<br/>step-ca · own CA key"]
    acc["Access service"]
    mesh["Tailscale · NetBird"]
    sink["Log collector ·<br/>webhook receiver"]
  end
  sshd["sshd on your servers"]

  wasm -- "WebSocket: encrypted SSH" --> gate
  cli -- "WebSocket" --> gate
  mcp -- "WebSocket" --> gate
  ui -- "sign-in (PKCE)" --> idp
  api -- "verify tokens" --> idp
  api -- "sign public key" --> ca
  api -- "targets, authorize, sessions, heartbeat" --> acc
  api -- "device and reach" --> mesh
  gate -- "TCP, SSH only" --> sshd
  relay -- "JSON log, events" --> sink
```

!!! note "Diagram"
    This is a Mermaid sketch; a drawn diagram will replace it.

## The parts

**The SSH client.** `cmd/sshwasm` is a thin layer over `golang.org/x/crypto/ssh` and `github.com/pkg/sftp`, compiled
to WebAssembly. It holds the private key, does the SSH handshake with your server, and runs the shell and SFTP
channels. The page talks to it through one TypeScript contract, `web/src/ssh/api.ts`. The same code without browser
parts (`internal/sshclient`) is the command-line client's. It offers post-quantum key exchange first
(`mlkem768x25519-sha256`) and nothing built on SHA-1.

**The web app.** A React app (Vite) with terminal tabs (xterm.js) and Files tabs (SFTP). It reads its configuration
at load from `GET /api/v1/config`, so one image serves every deployment.

**The relay.** `internal/http` serves the web app and the API, verifies sign-ins, issues single-use tickets, has
certificates signed, and carries one SSH connection per WebSocket. It only copies bytes, and only:

- to servers an administrator named: `SSH_TARGETS`, an access service, or servers found in the mesh;
- once both sides have shown they speak SSH (the SSH gate);
- for this service's own page (`PUBLIC_HOST`).

See the [security model](security-model.md) for every rule.

**The command-line client and MCP server.** `cmd/shellsetu` and `internal/cli`. It signs in with its own public
client, has the relay sign a certificate for a key made in memory, asks for a ticket exactly as the page does, and
opens the WebSocket. `shellsetu mcp` serves the same to AI agents over the Model Context Protocol, and every session
it opens is an agent's to the relay. See [Terminal & AI agents](../terminal-and-agents/cli.md).

## Which system answers which question

| Question | Answered by | Without it |
| --- | --- | --- |
| Who is this? | your OpenID Connect provider; the relay verifies the token itself (RS256, issuer, audience, expiry) | nobody is known: the trial |
| What do they log in to servers with? | Vault, OpenBao, step-ca or the relay's own CA key, signing a short-lived certificate | a key or password the person already has |
| Which servers may they open? | an access service (your platform), or the mesh's discovery, or `SSH_TARGETS` | `SSH_TARGETS`, for everyone |
| May this device reach that server now? | the mesh access check (Tailscale or NetBird), and the access service's own device check | not asked |
| What happened? | the relay's log, the webhook, the access service's record, and your servers' sshd and audit logs | the relay's log |

## Where the servers come from

```mermaid
flowchart TB
  q{"Which source is set?"}
  q -->|"SSH_TARGETS"| st["Static list:<br/>everyone signed in sees all"]
  q -->|"ACCESS_API_URL"| as["Access service:<br/>targets per person, authorize per session,<br/>sessions recorded, heartbeat cuts"]
  q -->|"NETBIRD_TARGET_GROUPS or<br/>TAILSCALE_TARGET_TAGS"| md["Mesh discovery:<br/>peers in groups or nodes with tags"]
  st --> mesh{"Mesh access check on?"}
  as --> mesh
  md --> mesh
  mesh -->|"yes"| narrow["Narrowed to what the device may reach;<br/>rechecked while the session runs"]
  mesh -->|"no"| done["Host list"]
  narrow --> done
```

Exactly one source of servers is used. Mesh discovery requires that mesh's access check; setting it together with
`SSH_TARGETS` or an access service is a broken configuration, and the relay refuses everything rather than guess.

## What the relay keeps

Nothing on disk. In memory only:

- the tickets issued and not yet used (each for 30 seconds);
- for each certificate it signed and that is still valid, its serial, key fingerprint, owner and expiry (at most
  8,192), so it can mark a session `certificateVerified`;
- the sessions it carries and, with an access service, the ended ones not yet reported in a heartbeat;
- with a webhook, a queue of at most 1,000 events.

A restart forgets all of it. Open sessions end with the process, and the page reconnects them by itself when the
service is back.

## Code map

| Path | What lives there |
| --- | --- |
| `cmd/server` | the relay and web server: startup order, configuration warnings |
| `internal/config` | every server setting is read here and nowhere else |
| `internal/http` | API handlers, the relay and its rules (`relay.go`, `sshgate.go`) |
| `internal/oidc` | verifies the issuer's tokens |
| `internal/certs` | certificate issuers: Vault/OpenBao, step-ca, the relay's own key, and `kms/` for cloud keys |
| `internal/accessapi` | the client for the access service |
| `internal/mesh` | NetBird and Tailscale checks and discovery |
| `internal/events` | the webhook's events and delivery |
| `cmd/sshwasm`, `internal/sshclient` | the SSH client |
| `cmd/shellsetu`, `internal/cli` | the command-line client and MCP server |
| `web/` | the React app; `web/src/ssh/api.ts` is the contract with the WebAssembly client |

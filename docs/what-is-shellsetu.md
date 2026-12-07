# What is ShellSetu?

ShellSetu gives your team SSH to your servers from a browser tab, from a terminal and from AI agents, using the
identity provider, certificate authority, network, platform and logs your company already runs. It is free
(Apache-2.0) and you host it yourself.

*Setu* means bridge in Hindi and Sanskrit: ShellSetu bridges a browser tab, a terminal or an AI agent to your servers.

## The problem

Giving people a shell on a server usually means:

- VPN clients on every laptop;
- SSH keys copied onto laptops, and copied again when people change teams or leave;
- a spreadsheet, or someone's memory, of who has access to what;
- and often a paid access product on top, with its own users, groups and agents.

Most of what that product does, you already have. Your identity provider knows who people are. Vault, OpenBao or
step-ca can sign short-lived SSH certificates. Tailscale or NetBird knows which device may reach which server. A
service catalog such as Backstage knows who owns which server. Your log stack already collects sshd's log.

## The idea

ShellSetu is the small piece that connects them:

- **Sign-in** comes from your OpenID Connect provider (Entra ID, Okta, Keycloak or another).
- **Credentials** are short-lived SSH certificates that your CA signs for a key made in the tab. There is nothing to
  import and nothing to hand out. Your servers only need to trust the CA (`TrustedUserCAKeys`).
- **Who reaches which server** comes from a static list, from your mesh network, or from your platform through one
  small [access service API](byo/access-service.md).
- **The record** goes to your logs and SIEM: the certificate serial is in the relay's audit log and in sshd's log, so
  one search finds the whole session.

Every integration is optional. With none of them, ShellSetu runs as a trial: a fixed list of servers and keys or
passwords people already have.

## Three kinds of client

ShellSetu serves the same relay, rules and records to three kinds of client:

| Client | What it is | Where to read more |
| --- | --- | --- |
| **The browser** | A React app with an SSH and SFTP client compiled from Go to WebAssembly. Terminal and Files tabs, side by side. | [Architecture](how-it-works/architecture.md) |
| **The command-line client** | `shellsetu login`, `shellsetu ls`, `shellsetu ssh <server>`: the same SSH client as a native binary on Linux, macOS and Windows. | [Command-line client](terminal-and-agents/cli.md) |
| **AI agents** | `shellsetu mcp`, a Model Context Protocol server that lets an agent list servers, run commands and read and write files, inside guardrails you set. Off on the relay until you allow it. | [AI agents (MCP)](terminal-and-agents/ai-agents.md) |

## What runs where

```mermaid
flowchart LR
  subgraph laptop["The person's machine"]
    tab["Browser tab:<br/>React UI + ssh.wasm<br/>(holds the key)"]
    cli["shellsetu / shellsetu mcp<br/>(holds the key)"]
  end
  subgraph yours["Your infrastructure"]
    relay["ShellSetu relay<br/>(one container)"]
    idp["Identity provider"]
    ca["Vault / OpenBao / step-ca<br/>or the relay's own CA"]
    access["Access service<br/>(optional)"]
    mesh["Tailscale / NetBird<br/>(optional)"]
    logs["Logs, SIEM,<br/>webhook receiver"]
    sshd["sshd on your servers"]
  end
  tab -- "sign-in" --> idp
  tab -- "WebSocket: encrypted SSH bytes" --> relay
  cli -- "WebSocket: encrypted SSH bytes" --> relay
  relay -- "verify token, sign certificate" --> ca
  relay -- "who may open what" --> access
  relay -- "may this device reach it" --> mesh
  relay -- "audit log, events" --> logs
  relay -- "TCP, SSH only" --> sshd
```

- **On the person's machine**: the SSH client. In the browser it is WebAssembly in the page; on a terminal it is the
  `shellsetu` binary. The private key is made there, in memory, and never leaves.
- **On your infrastructure**: one container, the relay. It serves the web app, verifies sign-ins, has certificates
  signed, asks your systems who may open what, and copies encrypted SSH bytes between the client and the server.
  It writes JSON log lines to standard output and, if you want, signed events to a webhook.
- **On your servers**: nothing but sshd configured to trust your CA.

The SSH session is encrypted end to end between the tab and the server. The relay sees only ciphertext: it never has
a key, a keystroke, terminal output or a file.

## What it is not

- **Not a bastion that sees your sessions.** The relay cannot read or record what is typed; your servers' own audit
  (auditd, sshd's log) is the record of what happened inside a session. See [Logs and SIEM](integrations/logs-siem.md).
- **Not an identity provider, a CA or a directory.** It uses the ones you have.
- **Not an agent on your servers.** There is nothing to install there.
- **Not a general tunnel.** The relay carries only SSH, to servers an administrator named. Port forwarding, jump hosts,
  split panes and downloading a folder as one archive are not included.

## License

ShellSetu is licensed under the [Apache License 2.0](https://github.com/cb-sigma/shellsetu/blob/main/LICENSE).
Third-party notices are in [NOTICE](https://github.com/cb-sigma/shellsetu/blob/main/NOTICE). The Backstage plugins in
`contrib/backstage-plugin-shellsetu` are Apache-2.0 too.

Next: [Try it](getting-started/try-it.md), or read [Set it up](getting-started/set-it-up.md) for the whole path to
production.

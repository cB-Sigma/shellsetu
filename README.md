# ShellSetu

**Free, self-hosted SSH in a browser tab, wired into what you already run: your identity provider, your Vault, your network, your platform and your logs.**

[![CI](https://github.com/cb-sigma/shellsetu/actions/workflows/ci.yml/badge.svg)](https://github.com/cb-sigma/shellsetu/actions/workflows/ci.yml)
[![Docs](https://github.com/cb-sigma/shellsetu/actions/workflows/docs.yml/badge.svg)](https://cb-sigma.github.io/shellsetu/)
[![Go Report Card](https://goreportcard.com/badge/github.com/cb-sigma/shellsetu)](https://goreportcard.com/report/github.com/cb-sigma/shellsetu)
[![Go version](https://img.shields.io/github/go-mod/go-version/cb-sigma/shellsetu)](go.mod)
[![License](https://img.shields.io/github/license/cb-sigma/shellsetu)](LICENSE)

<p align="center">
  <img src="docs/media/shellsetu-tour.webp" width="800"
       alt="A 40-second tour: sign in with your identity provider, Vault signs a short-lived certificate, SSH in a browser tab, the network decides who reaches what, your platform (here Backstage) decides who gets which server, and every session lands in your logs">
</p>
<p align="center"><b>No new vendor, no per-seat licence, nothing to install.</b> Just the identity provider, Vault, network and logs you already have, working together.</p>

<p align="center">▶ <a href="https://cb-sigma.github.io/shellsetu/#watch-the-demo">Watch the 2-minute demo</a> · ▶ <a href="https://cb-sigma.github.io/shellsetu/#watch-the-demo">Your platform decides access, shown with Backstage (1 min)</a></p>

Giving people a shell on a server usually means VPN clients, SSH keys copied onto laptops, a spreadsheet of who has
access, and often a paid access product on top. You already own the pieces: an identity provider, almost certainly
Vault, and probably an internal network. ShellSetu connects them and gives your team SSH in a browser tab. It is free
(Apache-2.0) and you host it yourself.

The SSH client is Go compiled to WebAssembly and runs **in the page**, so the session is encrypted end to end between
the tab and your server. The small Go relay beside it only copies bytes, and only to servers your systems allow.

## Integrations

Each one is optional; none needs a ShellSetu agent on your servers. For certificates, sshd only needs
`TrustedUserCAKeys`.

| System | What ShellSetu does with it |
| --- | --- |
| **Sign-in**: Entra ID, Okta, Keycloak or another OpenID Connect provider | signs people in (authorization code with PKCE, a public client); the relay verifies every token itself |
| **SSH CA**: Vault, OpenBao, step-ca, or its own CA key (optionally in AWS KMS, Google Cloud KMS or Azure Key Vault, which are experimental) | has a short-lived certificate signed for a key made in the tab: nothing to import, nothing to hand out |
| **Mesh network**: NetBird or Tailscale | can veto any session: the person's device must be allowed to reach the server, and access removed there ends running sessions at the next recheck; can also list the servers from groups or tags |
| **Your platform**: whatever already knows who owns which server: Backstage ([plugins](contrib/backstage-plugin-shellsetu)), a service catalog or an in-house portal, through one small [access service API](docs/ACCESS_SERVICE.md) | lists each person's servers, authorizes every session, keeps the session record and cuts sessions it withdraws |
| **Keychain**: Vault KV version 2 | keeps each person's own keys and passwords in their own folder, never in the browser |
| **Logs and SIEM**: Loki and Grafana, Kibana, Splunk, any webhook receiver | the certificate serial is in the relay's audit log ([docs/LOGS.md](docs/LOGS.md)) and in sshd's log, so one search finds the whole session; a "Show logs" link opens your Grafana/Loki, Kibana or Splunk at that serial; signed session events go to any receiver ([docs/WEBHOOKS.md](docs/WEBHOOKS.md)) |

## Tour

Recorded on a demo setup with fictional people, servers and addresses, running real OpenSSH servers, Vault,
self-hosted NetBird, Backstage, auditd, Loki and Grafana.

<table>
  <tr>
    <td width="34%"><b>Uses your sign-in.</b><br>OpenID Connect: Entra ID, Okta, Keycloak and others. The demo uses
      ShellSetu's development issuer in their place.</td>
    <td><img src="docs/media/sign-in.webp" width="560" alt="The sign-in page of the development identity provider, standing in for Entra ID, Okta or Keycloak, with Ada Lovelace's account"></td>
  </tr>
  <tr>
    <td><b>Uses your CA.</b><br>After sign-in, Vault (or OpenBao, step-ca, or the relay's own CA key) signs a
      short-lived certificate for a key made in the tab.</td>
    <td><img src="docs/media/identity-card.webp" width="280" alt="The identity card: Ada Lovelace signed in, an Ed25519 certificate for principal ada that expires in 29 minutes"></td>
  </tr>
  <tr>
    <td><b>Uses your network and access rules.</b><br>NetBird or Tailscale can veto any session: the person's device
      must be allowed to reach the server, and access removed there ends running sessions at the next recheck (every
      minute by default).</td>
    <td><img src="docs/media/netbird-revoked.webp" width="560" alt="A web-1 terminal tab from the demo with the banner Access ended: the NetBird policy was turned off and the relay ended the session"></td>
  </tr>
  <tr>
    <td><b>Uses your platform.</b><br>Whatever already knows who owns which server decides who may open it, through
      one small <a href="docs/ACCESS_SERVICE.md">access service API</a>. Here it is Backstage: servers, who may open
      them, and live sessions from the catalog.</td>
    <td><img src="docs/media/backstage-ssh-access-live.webp" width="560" alt="pay-1's SSH access tab in Backstage: who may open it through team-payments, and Ada's live session with its certificate serial"></td>
  </tr>
  <tr>
    <td><b>Feeds your logs and SIEM.</b><br>The certificate serial is in the relay's audit log and in sshd's log, so
      one search finds the whole session, and a "Show logs" link opens your Grafana/Loki, Kibana or Splunk at that
      serial. A session trail in Grafana, from the demo.</td>
    <td><img src="docs/media/grafana-session-trail.webp" width="560" alt="A Grafana session trail from the demo: the commands audited in Ada's login on web-1, a watched file written, and the relay closing the session"></td>
  </tr>
</table>

### Backstage

In the demo, Backstage is ShellSetu's [access service](docs/ACCESS_SERVICE.md): servers are catalog resources owned
by teams, a person may open the servers their teams own, and removing them from a team cuts their running session.
The plugins are in [contrib/backstage-plugin-shellsetu](contrib/backstage-plugin-shellsetu): a frontend
(`backstage-plugin-shellsetu`), a sessions backend (`backstage-plugin-shellsetu-backend`) and the access service
itself (`backstage-plugin-shellsetu-access-backend`).

<img src="docs/media/backstage-catalog-servers.webp" width="560" alt="The Backstage catalog listing build-1, db-1, pay-1 and web-1 as ssh-server resources, each owned by a team">

## Features

*Setu* means bridge in Hindi and Sanskrit: ShellSetu bridges a browser tab, a terminal (the `shellsetu` command-line
client) or an AI agent (its MCP server) to your servers.

```
browser tab                                    ShellSetu                        your server
┌───────────────────────────────┐   WebSocket  ┌──────────────────┐    TCP      ┌──────────┐
│ React UI ── ssh.wasm (SSH +   │ ───────────► │ relay: copies     │ ──────────► │ sshd :22 │
│ SFTP client, holds your key)  │  encrypted   │ bytes, named      │  encrypted  └──────────┘
└───────────────────────────────┘  SSH bytes   │ servers only      │  SSH bytes
                                               └──────────────────┘
```

- **Terminal and Files tabs** side by side: xterm.js with search, links and true colour; an SFTP browser with
  previews, editing and large uploads and downloads.
- **Keys stay in the tab.** Imported keys, passphrases and passwords live in the tab's memory only, unless you ask for
  the optional keychain (Vault, a cloud secret store, or the browser under your passphrase).
- **Sign-in and short-lived certificates** (optional): OpenID Connect sign-in, and SSH certificates signed by Vault,
  OpenBao, step-ca or the relay's own CA (also in AWS KMS, Google Cloud KMS or Azure Key Vault, experimental). No key
  to import.
- **A relay with strict rules**: named servers only, SSH only on any port, no loopback or own addresses, one origin,
  session caps and a strict Content-Security-Policy.
- **Access services and meshes** (optional): servers, authorization and a session record from your own
  [access service](docs/ACCESS_SERVICE.md), and device checks or server discovery through NetBird or Tailscale.
- **Command-line client and MCP server** (`shellsetu`), using the relay exactly as the page does.
- **AI agents with their own identity** (WAG): agents on a platform that signs Workload Authorization Grants, such as
  Claude Managed Agents or Claude Tag, reach your servers through a remote MCP service, with a certificate from your
  CA for an account of their own, and no secret to store.
- **Post-quantum key exchange** where the server offers it, shown per session.

## Quick start

Everything below uses the published release, **0.1.0**: nothing to build. (To build it yourself, see
[Build from source / development](#build-from-source--development).)

### Run the relay (container image)

The relay is one image, `ghcr.io/cb-sigma/shellsetu`, for linux/amd64 and linux/arm64. Each release is tagged `:X.Y.Z`,
`:X.Y` and `:latest`; pin a version. Run it and name the servers it may reach (`name=host` or `name=host:port`,
comma-separated):

```sh
docker run --rm -p 8080:8080 \
  -e PUBLIC_HOST=localhost:8080 \
  -e SSH_TARGETS=web-1=192.0.2.10,db-1=192.0.2.20:2222 \
  ghcr.io/cb-sigma/shellsetu:0.1.0
```

Or with Docker Compose (`compose.yaml`, then `docker compose up -d`):

```yaml
services:
  shellsetu:
    image: ghcr.io/cb-sigma/shellsetu:0.1.0
    ports: ["8080:8080"]
    read_only: true
    environment:
      PUBLIC_HOST: localhost:8080
      SSH_TARGETS: web-1=192.0.2.10,db-1=192.0.2.20:2222
```

Open <http://localhost:8080>, import a private key (and its certificate, if your servers use one) or log in with a
password, and pick a server. Without sign-in anyone who can reach the page can use the relay to reach those servers'
SSH ports, so run it where only the intended people can reach it, or switch sign-in on. For a real deployment (TLS in
front, sign-in, certificates, Kubernetes), follow [Set it up](docs/getting-started/set-it-up.md).

### Install the command-line client

`shellsetu` (SSH client and MCP server) is a separate binary, not in the image. Each
[GitHub release](https://github.com/cb-sigma/shellsetu/releases) has it for Linux, macOS and Windows on amd64 and
arm64, with a `checksums.txt`:

```sh
VERSION=0.1.0
OS=linux        # or darwin
ARCH=amd64      # or arm64
curl -fsSLO "https://github.com/cb-sigma/shellsetu/releases/download/v${VERSION}/shellsetu_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/cb-sigma/shellsetu/releases/download/v${VERSION}/checksums.txt"
sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
tar -xzf "shellsetu_${VERSION}_${OS}_${ARCH}.tar.gz" shellsetu
sudo install -m 0755 shellsetu /usr/local/bin/shellsetu
```

On Windows, download `shellsetu_<version>_windows_<arch>.zip` and check it against `checksums.txt` the same way
([details](docs/terminal-and-agents/cli.md#install)). With Go 1.27 or newer, `go install` works too (it reports its
version as `dev`):

```sh
go install github.com/cb-sigma/shellsetu/cmd/shellsetu@v0.1.0
```

Features added since the last release, such as `shellsetu mcp serve` for [AI agents with WAG](docs/GUIDE.md#ai-agents-with-wag),
are in the next release; until then they need a build from `main` (`go install github.com/cb-sigma/shellsetu/cmd/shellsetu@main`
for the client, or the build below for the relay).

## Build from source / development

For working on ShellSetu itself, with Go 1.27 and Node 24.22.1 or newer:

```sh
make build                                          # SSH client, web app, then bin/server
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd &
SSH_TARGETS=dev=127.0.0.1:2222 ./bin/server         # open http://127.0.0.1:8080, import /tmp/devsshd/id_ed25519*
make cli                                            # bin/shellsetu-<os>-<arch>[.exe] for all six platforms
make docker                                         # the image, as the release builds it
```

`make lint`, `make test` and `make e2e` are the checks CI runs; [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/GUIDE.md](docs/GUIDE.md#build-test-lint) have the rest.

## Documentation

**Docs site: <https://cb-sigma.github.io/shellsetu/>**: what ShellSetu is, how to set it up end to end, every
integration, the APIs, and how to bring your own system. The same pages are in [docs/](docs/).

- [docs/GUIDE.md](docs/GUIDE.md): the full guide: features, the relay and its rules, sign-in and certificates,
  every setting, the command-line client, running and testing locally, the container.
- [.env.example](.env.example): every setting, with comments.
- [docs/ACCESS_SERVICE.md](docs/ACCESS_SERVICE.md), [docs/KEYCHAIN.md](docs/KEYCHAIN.md),
  [docs/DEEP_LINKS.md](docs/DEEP_LINKS.md), [docs/LOGS.md](docs/LOGS.md), [docs/WEBHOOKS.md](docs/WEBHOOKS.md).

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

ShellSetu is licensed under the [Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).
